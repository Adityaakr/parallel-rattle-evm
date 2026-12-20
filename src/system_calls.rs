//! EIP-7928 Pre-Execution (`block_access_index = 0`) and Post-Execution
//! (`block_access_index = n + 1`) System Calls.
//!
//! - **Index `0` (Pre-Execution)**:
//!   - EIP-4788 Beacon Block Root contract (`0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02`)
//!   - EIP-2935 Parent Block Hash history contract (`0x0000F90827F1C53a10cb7A02335B175320002935`)
//! - **Index `n + 1` (Post-Execution)**:
//!   - EIP-4895 Beacon Chain Validator Withdrawals (crediting `amount_gwei * 1e9` wei)

use std::collections::BTreeMap;

use crate::evm::StateReader;
use crate::types::{Address, SlotKey, TxAccessTrace, Word};

/// EIP-4788 Beacon Block Root system contract address.
pub const BEACON_ROOTS_ADDRESS: Address = Address([
    0x00, 0x0f, 0x3d, 0xf6, 0xd7, 0x32, 0x80, 0x7e, 0xf1, 0x31, 0x9f, 0xb7, 0xb8, 0xbb, 0x85,
    0x22, 0xd0, 0xbe, 0xac, 0x02,
]);

/// EIP-2935 Parent Block Hash history system contract address.
pub const HISTORY_STORAGE_ADDRESS: Address = Address([
    0x00, 0x00, 0xf9, 0x08, 0x27, 0xf1, 0xc5, 0x3a, 0x10, 0xcb, 0x7a, 0x02, 0x33, 0x5b, 0x17,
    0x53, 0x20, 0x00, 0x29, 0x35,
]);

/// EIP-4788 / EIP-2935 ring-buffer modulus.
pub const HISTORY_BUFFER_LENGTH: u64 = 8191;

/// EIP-4895 Beacon Chain withdrawal processed at `block_access_index = n + 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: Address,
    pub amount_gwei: u64,
}

impl Withdrawal {
    pub const fn amount_wei(&self) -> Word {
        (self.amount_gwei as Word).saturating_mul(1_000_000_000)
    }
}

/// Block-level system call inputs for EIP-7928 index `0` and index `n + 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCallContext {
    pub block_number: u64,
    pub timestamp: u64,
    pub parent_beacon_block_root: Word,
    pub parent_block_hash: Word,
    pub withdrawals: Vec<Withdrawal>,
}

/// Execute EIP-7928 pre-execution system calls (`block_access_index = 0`):
/// 1. EIP-4788 writes `timestamp` and `parent_beacon_block_root` into `BEACON_ROOTS_ADDRESS`.
/// 2. EIP-2935 writes `parent_block_hash` into `HISTORY_STORAGE_ADDRESS`.
pub fn execute_pre_execution_system_calls<S: StateReader>(
    state: &S,
    ctx: &SystemCallContext,
) -> TxAccessTrace {
    let mut trace = TxAccessTrace::default();

    // EIP-4788 beacon root ring buffer update
    let ts_slot = SlotKey::from_u64(ctx.timestamp % HISTORY_BUFFER_LENGTH);
    let root_slot = SlotKey::from_u64((ctx.timestamp % HISTORY_BUFFER_LENGTH) + HISTORY_BUFFER_LENGTH);
    trace.accounts_read.insert(BEACON_ROOTS_ADDRESS);
    trace.storage_reads.insert((BEACON_ROOTS_ADDRESS, ts_slot));
    trace.storage_reads.insert((BEACON_ROOTS_ADDRESS, root_slot));
    if state.storage(BEACON_ROOTS_ADDRESS, ts_slot) != ctx.timestamp as Word {
        trace
            .storage_writes
            .insert((BEACON_ROOTS_ADDRESS, ts_slot), ctx.timestamp as Word);
    }
    if state.storage(BEACON_ROOTS_ADDRESS, root_slot) != ctx.parent_beacon_block_root {
        trace
            .storage_writes
            .insert((BEACON_ROOTS_ADDRESS, root_slot), ctx.parent_beacon_block_root);
    }

    // EIP-2935 parent block hash ring buffer update
    let parent_slot = SlotKey::from_u64(ctx.block_number.saturating_sub(1) % HISTORY_BUFFER_LENGTH);
    trace.accounts_read.insert(HISTORY_STORAGE_ADDRESS);
    trace
        .storage_reads
        .insert((HISTORY_STORAGE_ADDRESS, parent_slot));
    if state.storage(HISTORY_STORAGE_ADDRESS, parent_slot) != ctx.parent_block_hash {
        trace
            .storage_writes
            .insert((HISTORY_STORAGE_ADDRESS, parent_slot), ctx.parent_block_hash);
    }

    trace
}

/// Execute EIP-7928 post-execution withdrawals (`block_access_index = n + 1`):
/// Credits every EIP-4895 withdrawal (`amount_gwei * 1e9` wei) to its recipient account.
pub fn execute_post_execution_withdrawals<S: StateReader>(
    state: &S,
    withdrawals: &[Withdrawal],
) -> TxAccessTrace {
    let mut trace = TxAccessTrace::default();
    let mut staged_balances: BTreeMap<Address, Word> = BTreeMap::new();

    for w in withdrawals {
        trace.accounts_read.insert(w.address);
        let cur = staged_balances
            .get(&w.address)
            .copied()
            .unwrap_or_else(|| state.balance(w.address));
        let next = cur.saturating_add(w.amount_wei());
        staged_balances.insert(w.address, next);
    }

    for (addr, val) in staged_balances {
        if val != state.balance(addr) {
            trace.balance_writes.insert(addr, val);
        }
    }

    trace
}
