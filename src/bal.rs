use std::collections::{BTreeMap, BTreeSet};

use crate::types::{Address, BlockAccessIndex, SlotKey, TxAccessTrace, Word};

/// A single state change recorded at a specific EIP-7928 `block_access_index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedChange<V> {
    pub index: BlockAccessIndex,
    pub value: V,
}

impl<V> IndexedChange<V> {
    pub const fn new(index: BlockAccessIndex, value: V) -> Self {
        Self { index, value }
    }
}

/// All post-transaction values written to a single storage slot within a block,
/// strictly ordered by ascending `block_access_index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotChanges {
    pub slot: SlotKey,
    pub changes: Vec<IndexedChange<Word>>,
}

/// EIP-7928 `AccountChanges`: all accesses and state mutations for a single account
/// across a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountChanges {
    pub address: Address,
    /// Storage slots modified during the block, strictly sorted by `slot`.
    pub storage_changes: Vec<SlotChanges>,
    /// Storage slots read without being modified in this block, strictly sorted by `slot`
    /// and strictly disjoint from `storage_changes`.
    pub storage_reads: Vec<SlotKey>,
    /// Post-tx balances, strictly sorted by `block_access_index`.
    pub balance_changes: Vec<IndexedChange<Word>>,
    /// Post-tx nonces, strictly sorted by `block_access_index`.
    pub nonce_changes: Vec<IndexedChange<u64>>,
    /// Post-tx contract bytecodes, strictly sorted by `block_access_index`.
    pub code_changes: Vec<IndexedChange<Vec<u8>>>,
}

impl AccountChanges {
    pub fn find_slot_changes(&self, slot: SlotKey) -> Option<&SlotChanges> {
        self.storage_changes
            .binary_search_by_key(&slot, |sc| sc.slot)
            .ok()
            .map(|idx| &self.storage_changes[idx])
    }

    pub fn has_storage_access(&self, slot: SlotKey) -> bool {
        self.find_slot_changes(slot).is_some() || self.storage_reads.binary_search(&slot).is_ok()
    }
}

/// EIP-7928 `BlockAccessList`: all account & storage accesses and post-step mutations
/// for a block, strictly sorted lexicographically by account `address`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BlockAccessList {
    pub accounts: Vec<AccountChanges>,
}

/// Errors encountered when checking EIP-7928 canonical BAL structural & ordering invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BalInvariantError {
    AccountsNotStrictlySorted {
        prev: Address,
        curr: Address,
    },
    StorageSlotsNotStrictlySorted {
        address: Address,
        prev: SlotKey,
        curr: SlotKey,
    },
    EmptySlotChanges {
        address: Address,
        slot: SlotKey,
    },
    StorageReadsNotStrictlySorted {
        address: Address,
        prev: SlotKey,
        curr: SlotKey,
    },
    SlotInBothChangesAndReads {
        address: Address,
        slot: SlotKey,
    },
    ChangesNotStrictlySorted {
        address: Address,
        field: &'static str,
        prev_index: BlockAccessIndex,
        curr_index: BlockAccessIndex,
    },
    IndexOutOfRange {
        address: Address,
        field: &'static str,
        index: BlockAccessIndex,
        min_index: BlockAccessIndex,
        max_index: BlockAccessIndex,
    },
}

fn check_strictly_sorted_changes<V>(
    address: Address,
    field: &'static str,
    changes: &[IndexedChange<V>],
    min_index: BlockAccessIndex,
    max_index: BlockAccessIndex,
) -> Result<(), BalInvariantError> {
    for (i, c) in changes.iter().enumerate() {
        if c.index < min_index || c.index > max_index {
            return Err(BalInvariantError::IndexOutOfRange {
                address,
                field,
                index: c.index,
                min_index,
                max_index,
            });
        }
        if i > 0 && changes[i - 1].index >= c.index {
            return Err(BalInvariantError::ChangesNotStrictlySorted {
                address,
                field,
                prev_index: changes[i - 1].index,
                curr_index: c.index,
            });
        }
    }
    Ok(())
}

impl BlockAccessList {
    pub fn new(accounts: Vec<AccountChanges>) -> Self {
        Self { accounts }
    }

    pub fn find_account(&self, address: Address) -> Option<&AccountChanges> {
        self.accounts
            .binary_search_by_key(&address, |a| a.address)
            .ok()
            .map(|idx| &self.accounts[idx])
    }

    /// Validate all EIP-7928 canonical ordering, disjointness, non-emptiness, and
    /// index-bound invariants for indices in `[min_index..=max_index]`.
    pub fn validate_ordering_range(
        &self,
        min_index: BlockAccessIndex,
        max_index: BlockAccessIndex,
    ) -> Result<(), BalInvariantError> {
        for (i, acct) in self.accounts.iter().enumerate() {
            if i > 0 && self.accounts[i - 1].address >= acct.address {
                return Err(BalInvariantError::AccountsNotStrictlySorted {
                    prev: self.accounts[i - 1].address,
                    curr: acct.address,
                });
            }

            for (j, sc) in acct.storage_changes.iter().enumerate() {
                if j > 0 && acct.storage_changes[j - 1].slot >= sc.slot {
                    return Err(BalInvariantError::StorageSlotsNotStrictlySorted {
                        address: acct.address,
                        prev: acct.storage_changes[j - 1].slot,
                        curr: sc.slot,
                    });
                }
                if sc.changes.is_empty() {
                    return Err(BalInvariantError::EmptySlotChanges {
                        address: acct.address,
                        slot: sc.slot,
                    });
                }
                check_strictly_sorted_changes(
                    acct.address,
                    "storage",
                    &sc.changes,
                    min_index,
                    max_index,
                )?;
            }

            for (j, &slot) in acct.storage_reads.iter().enumerate() {
                if j > 0 && acct.storage_reads[j - 1] >= slot {
                    return Err(BalInvariantError::StorageReadsNotStrictlySorted {
                        address: acct.address,
                        prev: acct.storage_reads[j - 1],
                        curr: slot,
                    });
                }
                if acct.find_slot_changes(slot).is_some() {
                    return Err(BalInvariantError::SlotInBothChangesAndReads {
                        address: acct.address,
                        slot,
                    });
                }
            }

            check_strictly_sorted_changes(
                acct.address,
                "balance",
                &acct.balance_changes,
                min_index,
                max_index,
            )?;
            check_strictly_sorted_changes(
                acct.address,
                "nonce",
                &acct.nonce_changes,
                min_index,
                max_index,
            )?;
            check_strictly_sorted_changes(
                acct.address,
                "code",
                &acct.code_changes,
                min_index,
                max_index,
            )?;
        }
        Ok(())
    }

    /// Convenience wrapper allowing indices `0..=max_index`.
    pub fn validate_ordering(&self, max_index: BlockAccessIndex) -> Result<(), BalInvariantError> {
        self.validate_ordering_range(0, max_index)
    }

    /// Build a canonical EIP-7928 `BlockAccessList` from an ordered sequence of
    /// `(block_access_index, TxAccessTrace)` pairs produced during block construction.
    pub fn from_traces(indexed_traces: &[(BlockAccessIndex, TxAccessTrace)]) -> Self {
        #[derive(Default)]
        struct AccBuilder {
            storage_changes: BTreeMap<SlotKey, Vec<IndexedChange<Word>>>,
            storage_reads: BTreeSet<SlotKey>,
            balance_changes: Vec<IndexedChange<Word>>,
            nonce_changes: Vec<IndexedChange<u64>>,
            code_changes: Vec<IndexedChange<Vec<u8>>>,
        }

        let mut map: BTreeMap<Address, AccBuilder> = BTreeMap::new();

        for (index, trace) in indexed_traces {
            for &addr in &trace.accounts_read {
                map.entry(addr).or_default();
            }
            for &(addr, slot) in &trace.storage_reads {
                map.entry(addr).or_default().storage_reads.insert(slot);
            }
            for (&addr, &bal) in &trace.balance_writes {
                map.entry(addr)
                    .or_default()
                    .balance_changes
                    .push(IndexedChange::new(*index, bal));
            }
            for (&addr, &nonce) in &trace.nonce_writes {
                map.entry(addr)
                    .or_default()
                    .nonce_changes
                    .push(IndexedChange::new(*index, nonce));
            }
            for (addr, code) in &trace.code_writes {
                map.entry(*addr)
                    .or_default()
                    .code_changes
                    .push(IndexedChange::new(*index, code.clone()));
            }
            for (&(addr, slot), &val) in &trace.storage_writes {
                map.entry(addr)
                    .or_default()
                    .storage_changes
                    .entry(slot)
                    .or_default()
                    .push(IndexedChange::new(*index, val));
            }
        }

        let accounts = map
            .into_iter()
            .map(|(address, builder)| {
                let mut storage_changes = Vec::with_capacity(builder.storage_changes.len());
                for (slot, mut changes) in builder.storage_changes {
                    changes.sort_by_key(|c| c.index);
                    storage_changes.push(SlotChanges { slot, changes });
                }
                let storage_reads = builder
                    .storage_reads
                    .into_iter()
                    .filter(|slot| {
                        storage_changes
                            .binary_search_by_key(slot, |sc| sc.slot)
                            .is_err()
                    })
                    .collect();

                let mut balance_changes = builder.balance_changes;
                balance_changes.sort_by_key(|c| c.index);
                let mut nonce_changes = builder.nonce_changes;
                nonce_changes.sort_by_key(|c| c.index);
                let mut code_changes = builder.code_changes;
                code_changes.sort_by_key(|c| c.index);

                AccountChanges {
                    address,
                    storage_changes,
                    storage_reads,
                    balance_changes,
                    nonce_changes,
                    code_changes,
                }
            })
            .collect();

        Self { accounts }
    }
}
