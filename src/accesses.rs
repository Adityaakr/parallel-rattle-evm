//! Ordered access-list preceding-change lookup (`accesses.rs`).
//!
//! This module implements the core primitive proved in `proofs/src/Accesses.antt`
//! and specified in `rattle/src/accesses.rt`:
//!
//! Given a slice `changes: &[IndexedChange<V>]` whose indices are strictly
//! increasing (`i < j ==> changes[i].index < changes[j].index`) and a target
//! transaction index `tx_index`, `latest_preceding` returns the value of the
//! unique entry with the largest `index < tx_index`, or `None` if no such entry
//! exists.

use crate::bal::{AccountChanges, BlockAccessList, IndexedChange};
use crate::types::{Address, BlockAccessIndex, SlotKey, Word};

/// Check whether `changes` has strictly increasing `block_access_index` values.
pub fn is_strictly_sorted<V>(changes: &[IndexedChange<V>]) -> bool {
    changes.windows(2).all(|w| w[0].index < w[1].index)
}

/// Return the latest change strictly preceding `tx_index` using binary search
/// (`O(log m)`).
///
/// # Formal Contract (proved in `proofs/src/Accesses.antt`)
/// - **Precondition (`requires`)**: `is_strictly_sorted(changes)`.
/// - **Postcondition (`ensures`)**:
///   - `None` iff for every `c` in `changes`, `tx_index <= c.index`.
///   - `Some(c)` iff `c` is in `changes`, `c.index < tx_index`, and for every
///     `d` in `changes` with `d.index < tx_index`, `d.index <= c.index`.
pub fn latest_preceding_entry<V>(
    changes: &[IndexedChange<V>],
    tx_index: BlockAccessIndex,
) -> Option<&IndexedChange<V>> {
    debug_assert!(
        is_strictly_sorted(changes),
        "latest_preceding_entry requires strictly sorted change indices"
    );

    let mut lo: usize = 0;
    let mut hi: usize = changes.len();

    // Loop invariant:
    //   1. `lo <= hi <= changes.len()`
    //   2. For all `k < lo`: `changes[k].index < tx_index`
    //   3. For all `k >= hi`: `tx_index <= changes[k].index`
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if changes[mid].index < tx_index {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    if lo == 0 {
        None
    } else {
        Some(&changes[lo - 1])
    }
}

/// Convenience wrapper returning only the value of the latest preceding change.
pub fn latest_preceding<V>(
    changes: &[IndexedChange<V>],
    tx_index: BlockAccessIndex,
) -> Option<&V> {
    latest_preceding_entry(changes, tx_index).map(|c| &c.value)
}

/// Reference linear-scan specification (`O(m)`) matching the recursive AnTT definition
/// `latest_preceding_spec` in `proofs/src/Accesses.antt`.
pub fn latest_preceding_spec<V>(
    changes: &[IndexedChange<V>],
    tx_index: BlockAccessIndex,
) -> Option<&IndexedChange<V>> {
    let mut best: Option<&IndexedChange<V>> = None;
    for entry in changes {
        if entry.index < tx_index {
            best = Some(entry);
        }
    }
    best
}

/// `O(1)` amortized monotonic cursor for answering a non-decreasing sequence of
/// `tx_index` queries (`t_1 <= t_2 <= ... <= t_q`) over a strictly sorted change list.
///
/// While `latest_preceding_entry` achieves the optimal `O(log m)` comparison-model
/// bound for arbitrary random-access queries with zero preprocessing, batch pre-state
/// planners that walk transactions in ascending order (`0, 1, ..., n+1`) can advance
/// a cursor monotonically across `changes` in `O(m + q)` total time (`O(1)` amortized
/// per query, `O(1)` extra space).
#[derive(Clone, Debug)]
pub struct PrecedingCursor<'a, V> {
    changes: &'a [IndexedChange<V>],
    pos: usize,
    last_query: BlockAccessIndex,
}

impl<'a, V> PrecedingCursor<'a, V> {
    pub fn new(changes: &'a [IndexedChange<V>]) -> Self {
        debug_assert!(
            is_strictly_sorted(changes),
            "PrecedingCursor requires strictly sorted change indices"
        );
        Self {
            changes,
            pos: 0,
            last_query: 0,
        }
    }

    /// Return the latest change strictly preceding `tx_index` in `O(1)` amortized time.
    ///
    /// Requires non-decreasing `tx_index` calls; falls back cleanly to binary search if
    /// a caller queries out of order.
    pub fn next_preceding(&mut self, tx_index: BlockAccessIndex) -> Option<&'a IndexedChange<V>> {
        if tx_index < self.last_query {
            return latest_preceding_entry(self.changes, tx_index);
        }
        self.last_query = tx_index;
        while self.pos < self.changes.len() && self.changes[self.pos].index < tx_index {
            self.pos += 1;
        }
        if self.pos == 0 {
            None
        } else {
            Some(&self.changes[self.pos - 1])
        }
    }
}

/// Exact-index lookup: returns the value written at `block_access_index == tx_index`,
/// if any, in `O(log m)`.
pub fn change_at<V>(changes: &[IndexedChange<V>], tx_index: BlockAccessIndex) -> Option<&V> {
    debug_assert!(is_strictly_sorted(changes));
    changes
        .binary_search_by_key(&tx_index, |c| c.index)
        .ok()
        .map(|idx| &changes[idx].value)
}

/// Account-level preceding lookup helpers over an EIP-7928 `AccountChanges`.
impl AccountChanges {
    pub fn balance_before(&self, tx_index: BlockAccessIndex) -> Option<Word> {
        latest_preceding(&self.balance_changes, tx_index).copied()
    }

    pub fn nonce_before(&self, tx_index: BlockAccessIndex) -> Option<u64> {
        latest_preceding(&self.nonce_changes, tx_index).copied()
    }

    pub fn code_before(&self, tx_index: BlockAccessIndex) -> Option<&[u8]> {
        latest_preceding(&self.code_changes, tx_index).map(|v| v.as_slice())
    }

    pub fn storage_before(&self, slot: SlotKey, tx_index: BlockAccessIndex) -> Option<Word> {
        let sc = self.find_slot_changes(slot)?;
        latest_preceding(&sc.changes, tx_index).copied()
    }
}

/// Block-level preceding lookup helpers over an EIP-7928 `BlockAccessList`.
impl BlockAccessList {
    pub fn balance_before(&self, addr: Address, tx_index: BlockAccessIndex) -> Option<Word> {
        self.find_account(addr)?.balance_before(tx_index)
    }

    pub fn nonce_before(&self, addr: Address, tx_index: BlockAccessIndex) -> Option<u64> {
        self.find_account(addr)?.nonce_before(tx_index)
    }

    pub fn code_before(&self, addr: Address, tx_index: BlockAccessIndex) -> Option<&[u8]> {
        self.find_account(addr)?.code_before(tx_index)
    }

    pub fn storage_before(
        &self,
        addr: Address,
        slot: SlotKey,
        tx_index: BlockAccessIndex,
    ) -> Option<Word> {
        self.find_account(addr)?.storage_before(slot, tx_index)
    }
}
