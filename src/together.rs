//! Parallel EIP-7928 block execution and complete BAL validation (`together.rs`).
//!
//! Executes all phases of an Ethereum block concurrently against their
//! reconstructed EIP-7928 pre-states (`plan.rs` + `accesses.rs`):
//! - Index `0`: Pre-execution system calls (EIP-4788 beacon roots, EIP-2935 block history)
//! - Indices `1..=n`: Block transactions across OS worker threads (`std::thread::scope`)
//! - Index `n + 1`: Post-execution EIP-4895 validator withdrawals
//!
//! Enforces:
//! 1. Header `block_access_list_hash` Keccak-256 verification
//! 2. Canonical BAL ordering, non-empty `SlotChanges`, disjoint `storage_changes` & `storage_reads`, index bounds
//! 3. Intrinsic transaction validity & block gas limit (`BlockExecutionError::InvalidTransaction`)
//! 4. Exact read completeness, read soundness (no phantom accounts/storage_reads), write soundness, and write completeness (no phantom writes)
//! 5. Real Ethereum Yellow Paper MPT `state_root` and `receipts_root` commitments

use std::collections::{BTreeMap, BTreeSet};

use crate::accesses::change_at;
use crate::bal::{BalInvariantError, BlockAccessList};
use crate::crypto::Hash256;
use crate::encoding::{
    bal_ssz_hash_tree_root, block_access_list_hash, encode_bal_rlp, encode_bal_ssz,
    verify_bal_hash,
};
use crate::evm::{apply_trace, execute_tx};
use crate::mpt::receipts_trie_root;
use crate::plan::{reconstruct_final_state, TxPreStateView};
use crate::system_calls::{
    execute_post_execution_withdrawals, execute_pre_execution_system_calls, SystemCallContext,
};
use crate::types::{
    Address, BlockAccessIndex, BlockEnv, InvalidTransactionError, SlotKey, Transaction,
    TxAccessTrace, TxExecutionOutcome, TxReceipt, Word, WorldState,
};

/// Result of executing a valid block (either sequentially or in parallel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockExecutionResult {
    pub final_state: WorldState,
    /// Real Ethereum Yellow Paper Merkle Patricia Trie (MPT) world state root.
    pub state_root: Hash256,
    /// Real Ethereum MPT receipts trie root.
    pub receipts_root: Hash256,
    pub receipts: Vec<TxReceipt>,
    pub cumulative_gas_used: u64,
    pub bal: BlockAccessList,
    /// EIP-7928 `block_access_list_hash = keccak256(rlp.encode(bal))`.
    pub bal_hash: Hash256,
    /// Canonical SSZ SHA-256 `hash_tree_root(bal)`.
    pub ssz_root: Hash256,
    pub rlp_size: usize,
    pub ssz_size: usize,
}

/// Top-level block execution error distinguishing invalid transactions from BAL mismatches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockExecutionError {
    InvalidTransaction(InvalidTransactionError),
    Validation(ParallelValidationError),
    /// A worker thread panicked (an engine bug). The block is reported as not
    /// executed instead of taking the whole process down.
    WorkerPanicked { worker: &'static str, message: String },
}

type TxResults = Vec<(usize, Result<TxExecutionOutcome, InvalidTransactionError>)>;

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

fn join_worker<T>(
    handle: std::thread::ScopedJoinHandle<'_, T>,
    worker: &'static str,
) -> Result<T, BlockExecutionError> {
    handle
        .join()
        .map_err(|payload| BlockExecutionError::WorkerPanicked {
            worker,
            message: panic_message(payload.as_ref()),
        })
}

/// Spawn a scoped worker with a stack large enough for nested EVM calls.
fn spawn_evm_worker<'scope, 'env, T, F>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> Result<std::thread::ScopedJoinHandle<'scope, T>, BlockExecutionError>
where
    F: FnOnce() -> T + Send + 'scope,
    T: Send + 'scope,
{
    std::thread::Builder::new()
        .stack_size(crate::evm::EVM_THREAD_STACK_BYTES)
        .spawn_scoped(scope, f)
        .map_err(|e| BlockExecutionError::WorkerPanicked {
            worker: "thread spawn",
            message: e.to_string(),
        })
}

/// Execute the transactions `txs` (block access indices `1..=n`) on up to
/// `num_threads` scoped worker threads, each against its own BAL-reconstructed
/// pre-state. Results come back ordered by transaction position.
fn run_tx_workers(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
    bal: &BlockAccessList,
    num_threads: usize,
) -> Result<Vec<Result<TxExecutionOutcome, InvalidTransactionError>>, BlockExecutionError> {
    if txs.is_empty() {
        return Ok(Vec::new());
    }
    let workers = num_threads.max(1).min(txs.len());
    let chunk_size = txs.len().div_ceil(workers);
    let parts: Vec<TxResults> = std::thread::scope(|scope| {
        let handles: Vec<_> = txs
            .chunks(chunk_size)
            .enumerate()
            .map(|(chunk_idx, chunk)| {
                let base_offset = chunk_idx * chunk_size;
                spawn_evm_worker(scope, move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    for (offset, tx) in chunk.iter().enumerate() {
                        let idx = base_offset + offset;
                        let tx_index = (idx + 1) as BlockAccessIndex;
                        let prestate = TxPreStateView::new(initial_state, bal, tx_index);
                        local.push((idx, execute_tx(&prestate, env, tx, tx_index)));
                    }
                    local
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Join every handle (even after a failure) so no panic escapes the scope.
        let joined: Vec<_> = handles
            .into_iter()
            .map(|h| join_worker(h, "transaction worker"))
            .collect();
        joined.into_iter().collect::<Result<Vec<_>, _>>()
    })?;

    let mut ordered: BTreeMap<usize, Result<TxExecutionOutcome, InvalidTransactionError>> =
        BTreeMap::new();
    for part in parts {
        for (idx, outcome) in part {
            ordered.insert(idx, outcome);
        }
    }
    Ok(ordered.into_values().collect())
}

impl From<InvalidTransactionError> for BlockExecutionError {
    fn from(e: InvalidTransactionError) -> Self {
        Self::InvalidTransaction(e)
    }
}

impl From<ParallelValidationError> for BlockExecutionError {
    fn from(e: ParallelValidationError) -> Self {
        Self::Validation(e)
    }
}

/// Detailed validation failure when a supplied EIP-7928 BAL does not match header
/// commitments, canonical invariants, or actual execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParallelValidationError {
    BalHashMismatch {
        expected: Hash256,
        computed: Hash256,
    },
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
    PhantomBalAccount {
        address: Address,
    },
    PhantomBalStorageRead {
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

fn build_result(
    final_state: WorldState,
    receipts: Vec<TxReceipt>,
    bal: BlockAccessList,
) -> BlockExecutionResult {
    let rlp = encode_bal_rlp(&bal);
    let ssz = encode_bal_ssz(&bal);
    let bal_hash = crate::crypto::keccak256(&rlp);
    let ssz_root = bal_ssz_hash_tree_root(&bal);
    let state_root = final_state.state_root();
    let receipts_root = receipts_trie_root(&receipts);
    let cumulative_gas_used = receipts
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.gas_used));
    BlockExecutionResult {
        final_state,
        state_root,
        receipts_root,
        receipts,
        cumulative_gas_used,
        bal,
        bal_hash,
        ssz_root,
        rlp_size: rlp.len(),
        ssz_size: ssz.len(),
    }
}

fn check_block_gas_limit(
    receipts: &[TxReceipt],
    block_gas_limit: u64,
) -> Result<(), InvalidTransactionError> {
    let mut cumulative: u64 = 0;
    for r in receipts {
        cumulative = cumulative.saturating_add(r.gas_used);
        if cumulative > block_gas_limit {
            return Err(InvalidTransactionError::BlockGasLimitExceeded {
                tx_index: r.tx_index,
                cumulative_gas: cumulative,
                block_gas_limit,
            });
        }
    }
    Ok(())
}

/// Sequential reference block executor for transaction-only blocks (`1..=n`).
pub fn execute_block_sequential(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
) -> Result<BlockExecutionResult, BlockExecutionError> {
    let mut state = initial_state.clone();
    let mut receipts = Vec::with_capacity(txs.len());
    let mut indexed_traces: Vec<(BlockAccessIndex, TxAccessTrace)> = Vec::with_capacity(txs.len());
    let mut cumulative_gas: u64 = 0;

    for (i, tx) in txs.iter().enumerate() {
        let tx_index = (i + 1) as BlockAccessIndex;
        let outcome = execute_tx(&state, env, tx, tx_index)?;
        cumulative_gas = cumulative_gas.saturating_add(outcome.receipt.gas_used);
        if cumulative_gas > env.gas_limit {
            return Err(BlockExecutionError::InvalidTransaction(
                InvalidTransactionError::BlockGasLimitExceeded {
                    tx_index,
                    cumulative_gas,
                    block_gas_limit: env.gas_limit,
                },
            ));
        }
        apply_trace(&mut state, &outcome.trace);
        receipts.push(outcome.receipt);
        indexed_traces.push((tx_index, outcome.trace));
    }

    state.canonicalize();
    let bal = BlockAccessList::from_traces(&indexed_traces);
    Ok(build_result(state, receipts, bal))
}

/// Sequential reference executor for a complete 3-phase EIP-7928 block (`0`, `1..=n`, `n+1`).
pub fn execute_full_block_sequential(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
    sys_ctx: &SystemCallContext,
) -> Result<BlockExecutionResult, BlockExecutionError> {
    let mut state = initial_state.clone();
    let mut receipts = Vec::with_capacity(txs.len());
    let mut indexed_traces: Vec<(BlockAccessIndex, TxAccessTrace)> =
        Vec::with_capacity(txs.len() + 2);
    let mut cumulative_gas: u64 = 0;

    // Phase 0: Pre-execution system calls (index = 0)
    let pre_trace = execute_pre_execution_system_calls(&state, sys_ctx);
    apply_trace(&mut state, &pre_trace);
    indexed_traces.push((0, pre_trace));

    // Phase 1..=n: Block transactions
    for (i, tx) in txs.iter().enumerate() {
        let tx_index = (i + 1) as BlockAccessIndex;
        let outcome = execute_tx(&state, env, tx, tx_index)?;
        cumulative_gas = cumulative_gas.saturating_add(outcome.receipt.gas_used);
        if cumulative_gas > env.gas_limit {
            return Err(BlockExecutionError::InvalidTransaction(
                InvalidTransactionError::BlockGasLimitExceeded {
                    tx_index,
                    cumulative_gas,
                    block_gas_limit: env.gas_limit,
                },
            ));
        }
        apply_trace(&mut state, &outcome.trace);
        receipts.push(outcome.receipt);
        indexed_traces.push((tx_index, outcome.trace));
    }

    // Phase n+1: Post-execution EIP-4895 withdrawals (index = n + 1)
    let post_index = (txs.len() + 1) as BlockAccessIndex;
    let post_trace = execute_post_execution_withdrawals(&state, &sys_ctx.withdrawals);
    apply_trace(&mut state, &post_trace);
    indexed_traces.push((post_index, post_trace));

    state.canonicalize();
    let bal = BlockAccessList::from_traces(&indexed_traces);
    Ok(build_result(state, receipts, bal))
}

/// Complete EIP-7928 BAL validation against observed execution traces:
/// 1. **Read completeness**: every observed account & storage read is present in `bal`
/// 2. **Write soundness**: every observed write matches `bal` at `(tx_index, field)` with identical value
/// 3. **Write completeness**: every write entry in `bal` was actually produced (zero phantom writes)
/// 4. **Read soundness**: every account & `storage_reads` entry in `bal` was actually touched (zero phantom accounts/reads)
pub fn validate_indexed_traces_against_bal(
    bal: &BlockAccessList,
    indexed_traces: &[(BlockAccessIndex, &TxAccessTrace)],
) -> Result<(), ParallelValidationError> {
    let mut observed_accounts: BTreeSet<Address> = BTreeSet::new();
    let mut observed_storage_reads: BTreeSet<(Address, SlotKey)> = BTreeSet::new();
    let mut observed_balance_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_nonce_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_code_writes: BTreeSet<(BlockAccessIndex, Address)> = BTreeSet::new();
    let mut observed_storage_writes: BTreeSet<(BlockAccessIndex, Address, SlotKey)> =
        BTreeSet::new();

    for &(tx_index, trace) in indexed_traces {
        for &addr in &trace.accounts_read {
            observed_accounts.insert(addr);
            if bal.find_account(addr).is_none() {
                return Err(ParallelValidationError::UndeclaredAccountRead {
                    tx_index,
                    address: addr,
                });
            }
        }

        for &(addr, slot) in &trace.storage_reads {
            observed_accounts.insert(addr);
            observed_storage_reads.insert((addr, slot));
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
            observed_accounts.insert(addr);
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
            observed_accounts.insert(addr);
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
            observed_accounts.insert(*addr);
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
            observed_accounts.insert(addr);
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

    // Complete soundness sweep: reject phantom accounts, phantom storage_reads, and phantom writes.
    for acct in &bal.accounts {
        if !observed_accounts.contains(&acct.address) {
            return Err(ParallelValidationError::PhantomBalAccount {
                address: acct.address,
            });
        }
        for &slot in &acct.storage_reads {
            if !observed_storage_reads.contains(&(acct.address, slot)) {
                return Err(ParallelValidationError::PhantomBalStorageRead {
                    address: acct.address,
                    slot,
                });
            }
        }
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

/// Validate transaction-only outcomes (`1..=txs.len()`) against `bal`.
pub fn validate_outcomes_against_bal(
    bal: &BlockAccessList,
    outcomes: &[TxExecutionOutcome],
) -> Result<(), ParallelValidationError> {
    let indexed: Vec<(BlockAccessIndex, &TxAccessTrace)> = outcomes
        .iter()
        .enumerate()
        .map(|(i, o)| ((i + 1) as BlockAccessIndex, &o.trace))
        .collect();
    validate_indexed_traces_against_bal(bal, &indexed)
}

/// Execute all transactions in a block **in parallel** using an EIP-7928 BAL (`1..=n`).
pub fn execute_block_parallel(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
    bal: &BlockAccessList,
    num_threads: usize,
) -> Result<BlockExecutionResult, BlockExecutionError> {
    let max_index = txs.len() as BlockAccessIndex;
    let min_index = if txs.is_empty() { 0 } else { 1 };
    bal.validate_ordering_range(min_index, max_index)
        .map_err(ParallelValidationError::InvalidBalOrdering)?;

    if txs.is_empty() {
        validate_outcomes_against_bal(bal, &[])?;
        let final_state = reconstruct_final_state(initial_state, bal, 0);
        return Ok(build_result(final_state, Vec::new(), bal.clone()));
    }

    let mut outcomes = Vec::with_capacity(txs.len());
    for res in run_tx_workers(initial_state, env, txs, bal, num_threads)? {
        outcomes.push(res?);
    }

    validate_outcomes_against_bal(bal, &outcomes)?;

    let receipts: Vec<TxReceipt> = outcomes.into_iter().map(|o| o.receipt).collect();
    check_block_gas_limit(&receipts, env.gas_limit)?;
    let final_state = reconstruct_final_state(initial_state, bal, max_index);

    Ok(build_result(final_state, receipts, bal.clone()))
}

/// Execute a complete 3-phase EIP-7928 block (`0` pre-exec, `1..=n` txs, `n+1` withdrawals)
/// **in parallel** with optional Keccak-256 `block_access_list_hash` header verification.
pub fn execute_full_block_parallel(
    initial_state: &WorldState,
    env: &BlockEnv,
    txs: &[Transaction],
    sys_ctx: &SystemCallContext,
    bal: &BlockAccessList,
    expected_bal_hash: Option<Hash256>,
    num_threads: usize,
) -> Result<BlockExecutionResult, BlockExecutionError> {
    if let Some(expected) = expected_bal_hash {
        verify_bal_hash(bal, expected).map_err(|m| ParallelValidationError::BalHashMismatch {
            expected: m.expected,
            computed: m.computed,
        })?;
    }

    let post_index = (txs.len() + 1) as BlockAccessIndex;
    bal.validate_ordering_range(0, post_index)
        .map_err(ParallelValidationError::InvalidBalOrdering)?;

    let (pre_trace, tx_results, post_trace) = std::thread::scope(|scope| {
        let pre_handle = spawn_evm_worker(scope, || {
            let prestate = TxPreStateView::new(initial_state, bal, 0);
            execute_pre_execution_system_calls(&prestate, sys_ctx)
        })?;

        let post_handle = spawn_evm_worker(scope, || {
            let prestate = TxPreStateView::new(initial_state, bal, post_index);
            execute_post_execution_withdrawals(&prestate, &sys_ctx.withdrawals)
        })?;

        let tx_res = run_tx_workers(initial_state, env, txs, bal, num_threads);
        let pre = join_worker(pre_handle, "pre-execution system-call worker");
        let post = join_worker(post_handle, "post-execution withdrawal worker");
        Ok::<_, BlockExecutionError>((pre?, tx_res?, post?))
    })?;

    let mut outcomes = Vec::with_capacity(txs.len());
    for res in tx_results {
        outcomes.push(res?);
    }

    let mut all_traces: Vec<(BlockAccessIndex, &TxAccessTrace)> =
        Vec::with_capacity(outcomes.len() + 2);
    all_traces.push((0, &pre_trace));
    for (i, o) in outcomes.iter().enumerate() {
        all_traces.push(((i + 1) as BlockAccessIndex, &o.trace));
    }
    all_traces.push((post_index, &post_trace));

    validate_indexed_traces_against_bal(bal, &all_traces)?;

    let receipts: Vec<TxReceipt> = outcomes.into_iter().map(|o| o.receipt).collect();
    check_block_gas_limit(&receipts, env.gas_limit)?;
    let final_state = reconstruct_final_state(initial_state, bal, post_index);

    let res = build_result(final_state, receipts, bal.clone());
    debug_assert_eq!(res.bal_hash, block_access_list_hash(bal));
    Ok(res)
}

/// Summary statistics for telemetry and demos.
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

/// Encode a `Word` (`U256`) as a standard 32-byte ABI big-endian calldata argument.
pub fn encode_u256_arg(v: impl Into<Word>) -> [u8; 32] {
    v.into().to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_panic_becomes_an_error_not_a_crash() {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let res: Result<u32, BlockExecutionError> = std::thread::scope(|scope| {
            let h = scope.spawn(|| -> u32 { panic!("boom in worker") });
            join_worker(h, "transaction worker")
        });
        std::panic::set_hook(default_hook);
        assert_eq!(
            res,
            Err(BlockExecutionError::WorkerPanicked {
                worker: "transaction worker",
                message: "boom in worker".to_string(),
            })
        );
    }

    #[test]
    fn healthy_worker_result_is_passed_through() {
        let res = std::thread::scope(|scope| join_worker(scope.spawn(|| 7u32), "w"));
        assert_eq!(res, Ok(7));
    }
}
