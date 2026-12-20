//! Transaction pre-state reconstruction (`plan.rs`).
//!
//! Given the block's initial `WorldState` (`S_0`), a validated EIP-7928
//! `BlockAccessList`, and a target `block_access_index` `t`, this module
//! reconstructs the exact pre-state seen by transaction `t` without waiting
//! for transactions `1..t-1` to execute.
//!
//! Corresponds to the formal pre-state theorem proved in `proofs/src/Plan.antt`
//! and specified in `rattle/src/plan.rt`.

use crate::accesses::latest_preceding;
use crate::bal::BlockAccessList;
use crate::types::{Address, BlockAccessIndex, SlotKey, WorldState, Word};

/// Lightweight, read-only reconstructed view of world state immediately before
/// `tx_index`.
///
/// Every read resolves through `accesses::latest_preceding` on the BAL first,
/// falling back to `initial_state` if no preceding step modified the field.
#[derive(Clone, Copy, Debug)]
pub struct TxPreStateView<'a> {
    pub initial_state: &'a WorldState,
    pub bal: &'a BlockAccessList,
    pub tx_index: BlockAccessIndex,
}

impl<'a> TxPreStateView<'a> {
    pub const fn new(
        initial_state: &'a WorldState,
        bal: &'a BlockAccessList,
        tx_index: BlockAccessIndex,
    ) -> Self {
        Self {
            initial_state,
            bal,
            tx_index,
        }
    }

    pub fn balance(&self, addr: Address) -> Word {
        self.bal
            .balance_before(addr, self.tx_index)
            .unwrap_or_else(|| self.initial_state.balance(addr))
    }

    pub fn nonce(&self, addr: Address) -> u64 {
        self.bal
            .nonce_before(addr, self.tx_index)
            .unwrap_or_else(|| self.initial_state.nonce(addr))
    }

    pub fn code(&self, addr: Address) -> &[u8] {
        self.bal
            .code_before(addr, self.tx_index)
            .unwrap_or_else(|| self.initial_state.code(addr))
    }

    pub fn storage(&self, addr: Address, slot: SlotKey) -> Word {
        self.bal
            .storage_before(addr, slot, self.tx_index)
            .unwrap_or_else(|| self.initial_state.storage(addr, slot))
    }
}

/// Materialize the complete `WorldState` before `tx_index` by overlaying every
/// latest-preceding BAL entry onto `initial_state`.
///
/// When called with `tx_index = max_index + 1`, this produces the final
/// post-block `WorldState` directly from `(initial_state, bal)` (executionless
/// state reconstruction per EIP-7928).
pub fn reconstruct_state_before(
    initial_state: &WorldState,
    bal: &BlockAccessList,
    tx_index: BlockAccessIndex,
) -> WorldState {
    let mut state = initial_state.clone();

    for acct in &bal.accounts {
        if let Some(&bal_val) = latest_preceding(&acct.balance_changes, tx_index) {
            state.set_balance(acct.address, bal_val);
        }
        if let Some(&nonce_val) = latest_preceding(&acct.nonce_changes, tx_index) {
            state.set_nonce(acct.address, nonce_val);
        }
        if let Some(code_val) = latest_preceding(&acct.code_changes, tx_index) {
            state.set_code(acct.address, code_val.clone());
        }
        for sc in &acct.storage_changes {
            if let Some(&slot_val) = latest_preceding(&sc.changes, tx_index) {
                state.set_storage(acct.address, sc.slot, slot_val);
            }
        }
    }

    state.canonicalize();
    state
}

/// Build the final post-block `WorldState` from `(initial_state, bal)`.
pub fn reconstruct_final_state(
    initial_state: &WorldState,
    bal: &BlockAccessList,
    max_index: BlockAccessIndex,
) -> WorldState {
    reconstruct_state_before(initial_state, bal, max_index.saturating_add(1))
}
