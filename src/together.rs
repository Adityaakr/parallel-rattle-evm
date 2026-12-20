//! Parallel EIP-7928 block execution and validation (`together.rs`).
//!
//! Executes all transactions in a block concurrently against their reconstructed
//! EIP-7928 pre-states (`plan.rs` + `accesses.rs`), validates every transaction's
//! read/write footprint against the Block-Level Access List, and assembles the
//! post-block state.
//!
//! Corresponds to the parallel-equals-sequential equivalence theorem proved in
//! `proofs/src/Together.antt` and specified in `rattle/src/together.rt`.

use std::collections::{BTreeMap, BTreeSet};

use crate::accesses::change_at;
use crate::bal::{BalInvariantError, BlockAccessList};
use crate::evm::{apply_trace, execute_tx};
use crate::plan::{reconstruct_final_state, TxPreStateView};
use crate::types::{
    Address, BlockAccessIndex, BlockEnv, SlotKey, Transaction, TxAccessTrace, TxExecutionOutcome,
    TxReceipt, Word, WorldState,
};

/// Result of executing a full block (either sequentially or in parallel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockExecutionResult {
    pub final_state: WorldState,
    pub receipts: Vec<TxReceipt>,
    pub bal: BlockAccessList,
}

/// Detailed validation failure when a supplied EIP-7928 BAL does not match actual
/// transaction execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParallelValidationError {
    InvalidBalOrdering(BalInvariantError),
    UndeclaredAccountRead {
        tx_index: BlockAccessIndex,
        address: Address,
    },
    UndeclaredStorageRead {
        tx_index: BlockAccessIndex,
        address: Address,
        slot: SlotKey,
    },
    MissingOrMismatchedWrite {
        tx_index: BlockAccessIndex,
        address: Address,
        field: &'static str,
        slot: Option<SlotKey>,
    },
    PhantomBalWrite {
        tx_index: BlockAccessIndex,
        address: Address,
        field: &'static str,
        slot: Option<SlotKey>,
    },
}

/// Sequential reference block executor (also acts as the block-builder BAL generator).
pub fn execute_block_sequential(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
) -> BlockExecutionResult {
    let mut state = initial_state.clone();
    let mut receipts = Vec::with_capacity(txs.len());
    let mut indexed_traces: Vec<(BlockAccessIndex, TxAccessTrace)> = Vec::with_capacity(txs.len());

    for (i, tx) in txs.iter().enumerate() {
        let tx_index = (i + 1) as BlockAccessIndex;
        let outcome = execute_tx(&state, env, tx, tx_index);
        apply_trace(&mut state, &outcome.trace);
        receipts.push(outcome.receipt);
        indexed_traces.push((tx_index, outcome.trace));
    }

    state.canonicalize();
    let bal = BlockAccessList::from_traces(&indexed_traces);

    BlockExecutionResult {
        final_state: state,
        receipts,
        bal,
    }
}

/// Validate that `outcomes` (indexed `1..=txs.len()`) match `bal` with exact
/// read-completeness, write-soundness, and write-completeness (no phantom writes).
pub fn validate_outcomes_against_bal(
    bal: &BlockAccessList,
    outcomes: &[TxExecutionOutcome],
) -> Result<(), ParallelValidationError> {
    // 1. Check read completeness and write soundness for every transaction.
    let mut observed_balance_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_nonce_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_code_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_storage_writes: BTreeSet<(BlockAccessIndex, Address, SlotKey)> =
        BTreeSet::new();

    for (i, outcome) in outcomes.iter().enumerate() {
        let tx_index = (i + 1) as BlockAccessIndex;
        let trace = &outcome.trace;

        for &addr in &trace.accounts_read {
            if bal.find_account(addr).is_none() {
                return Err(ParallelValidationError::UndeclaredAccountRead {
                    tx_index,
                    address: addr,
                });
            }
        }

        for &(addr, slot) in &trace.storage_reads {
            let ok = bal
                .find_account(addr)
                .is_some_and(|acct| acct.has_storage_access(slot));
            if !ok {
                return Err(ParallelValidationError::UndeclaredStorageRead {
                    tx_index,
                    address: addr,
                    slot,
                });
            }
        }

        for (&addr, &val) in &trace.balance_writes {
            let expected = bal
                .find_account(addr)
                .and_then(|a| change_at(&a.balance_changes, tx_index))
                .copied();
            if expected != Some(val) {
                return Err(ParallelValidationError::MissingOrMismatchedWrite {
                    tx_index,
                    address: addr,
                    field: "balance",
                    slot: None,
                });
            }
            observed_balance_writes.insert((tx_index, addr));
        }

        for (&addr, &nonce) in &trace.nonce_writes {
            let expected = bal
                .find_account(addr)
                .and_then(|a| change_at(&a.nonce_changes, tx_index))
                .copied();
            if expected != Some(nonce) {
                return Err(ParallelValidationError::MissingOrMismatchedWrite {
                    tx_index,
                    address: addr,
                    field: "nonce",
                    slot: None,
                });
            }
            observed_nonce_writes.insert((tx_index, addr));
        }

        for (addr, code) in &trace.code_writes {
            let expected = bal
                .find_account(*addr)
                .and_then(|a| change_at(&a.code_changes, tx_index));
            if expected != Some(code) {
                return Err(ParallelValidationError::MissingOrMismatchedWrite {
                    tx_index,
                    address: *addr,
                    field: "code",
                    slot: None,
                });
            }
            observed_code_writes.insert((tx_index, *addr));
        }

        for (&(addr, slot), &val) in &trace.storage_writes {
            let expected = bal
                .find_account(addr)
                .and_then(|a| a.find_slot_changes(slot))
                .and_then(|sc| change_at(&sc.changes, tx_index))
                .copied();
            if expected != Some(val) {
                return Err(ParallelValidationError::MissingOrMismatchedWrite {
                    tx_index,
                    address: addr,
                    field: "storage",
                    slot: Some(slot),
                });
            }
            observed_storage_writes.insert((tx_index, addr, slot));
        }
    }

    // 2. Check write completeness: every BAL change entry must correspond to an
    //    actual write produced by the matching transaction (no phantom/forged entries).
    for acct in &bal.accounts {
        for c in &acct.balance_changes {
            if !observed_balance_writes.contains(&(c.index, acct.address)) {
                return Err(ParallelValidationError::PhantomBalWrite {
                    tx_index: c.index,
                    address: acct.address,
                    field: "balance",
                    slot: None,
                });
            }
        }
        for c in &acct.nonce_changes {
            if !observed_nonce_writes.contains(&(c.index, acct.address)) {
                return Err(ParallelValidationError::PhantomBalWrite {
                    tx_index: c.index,
                    address: acct.address,
                    field: "nonce",
                    slot: None,
                });
            }
        }
        for c in &acct.code_changes {
            if !observed_code_writes.contains(&(c.index, acct.address)) {
                return Err(ParallelValidationError::PhantomBalWrite {
                    tx_index: c.index,
                    address: acct.address,
                    field: "code",
                    slot: None,
                });
            }
        }
        for sc in &acct.storage_changes {
            for c in &sc.changes {
                if !observed_storage_writes.contains(&(c.index, acct.address, sc.slot)) {
                    return Err(ParallelValidationError::PhantomBalWrite {
                        tx_index: c.index,
                        address: acct.address,
                        field: "storage",
                        slot: Some(sc.slot),
                    });
                }
            }
        }
    }

    Ok(())
}

/// Execute all transactions in a block **in parallel** using an EIP-7928 BAL.
///
/// Each worker thread receives a slice of transactions and runs each transaction
/// `tx_index` against its independently reconstructed `TxPreStateView` (using
/// `plan.rs` + `accesses.rs`). Once all workers complete, every read/write trace
/// is strictly validated against `bal`, and the final state is reconstructed via
/// `plan::reconstruct_final_state`.
///
/// # Theorem (proved in `proofs/src/Together.antt`)
/// Whenever `execute_block_parallel(S_0, env, txs, bal, threads)` returns `Ok(par)`,
/// `par.receipts == seq.receipts` and `par.final_state == seq.final_state` where
/// `seq = execute_block_sequential(S_0, env, txs)`.
pub fn execute_block_parallel(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
    bal: &BlockAccessList,
    num_threads: usize,
) -> Result<BlockExecutionResult, ParallelValidationError> {
    let max_index = txs.len() as BlockAccessIndex;
    bal.validate_ordering(max_index)
        .map_err(ParallelValidationError::InvalidBalOrdering)?;

    if txs.is_empty() {
        validate_outcomes_against_bal(bal, &[])?;
        let final_state = reconstruct_final_state(initial_state, bal, 0);
        return Ok(BlockExecutionResult {
            final_state,
            receipts: Vec::new(),
            bal: bal.clone(),
        });
    }

    let workers = num_threads.max(1).min(txs.len());
    let chunk_size = txs.len().div_ceil(workers);

    let chunk_results: Vec<Vec<(usize, TxExecutionOutcome)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for (chunk_idx, chunk) in txs.chunks(chunk_size).enumerate() {
            let base_offset = chunk_idx * chunk_size;
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (offset, tx) in chunk.iter().enumerate() {
                    let idx = base_offset + offset;
                    let tx_index = (idx + 1) as BlockAccessIndex;
                    let prestate = TxPreStateView::new(initial_state, bal, tx_index);
                    let outcome = execute_tx(&prestate, env, tx, tx_index);
                    local.push((idx, outcome));
                }
                local
            }));
        }

        handles
            .into_iter()
            .map(|h| h.join().expect("parallel EVM worker panicked"))
            .collect()
    });

    let mut ordered_map: BTreeMap<usize, TxExecutionOutcome> = BTreeMap::new();
    for part in chunk_results {
        for (idx, outcome) in part {
            ordered_map.insert(idx, outcome);
        }
    }

    let outcomes: Vec<TxExecutionOutcome> = ordered_map.into_values().collect();
    validate_outcomes_against_bal(bal, &outcomes)?;

    let receipts = outcomes.into_iter().map(|o| o.receipt).collect();
    let final_state = reconstruct_final_state(initial_state, bal, max_index);

    Ok(BlockExecutionResult {
        final_state,
        receipts,
        bal: bal.clone(),
    })
}

/// Helper to summarize state diff counts for demos and telemetry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalStats {
    pub accounts: usize,
    pub storage_slots_modified: usize,
    pub storage_slots_read_only: usize,
    pub total_storage_writes: usize,
    pub total_balance_writes: usize,
    pub total_nonce_writes: usize,
    pub total_code_writes: usize,
    pub max_writes_to_single_slot: usize,
}

pub fn summarize_bal(bal: &BlockAccessList) -> BalStats {
    let mut stats = BalStats {
        accounts: bal.accounts.len(),
        ..BalStats::default()
    };
    for acct in &bal.accounts {
        stats.storage_slots_modified += acct.storage_changes.len();
        stats.storage_slots_read_only += acct.storage_reads.len();
        stats.total_balance_writes += acct.balance_changes.len();
        stats.total_nonce_writes += acct.nonce_changes.len();
        stats.total_code_writes += acct.code_changes.len();
        for sc in &acct.storage_changes {
            stats.total_storage_writes += sc.changes.len();
            if sc.changes.len() > stats.max_writes_to_single_slot {
                stats.max_writes_to_single_slot = sc.changes.len();
            }
        }
    }
    stats
}

/// Convenience helper for encoding a u64 into big-endian 8-byte calldata argument.
pub fn encode_u64_arg(v: Word) -> [u8; 8] {
    (v as u64).to_be_bytes()
}
