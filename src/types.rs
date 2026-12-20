use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// 20-byte Ethereum account address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub const fn from_u64(id: u64) -> Self {
        let mut bytes = [0u8; 20];
        let b = id.to_be_bytes();
        let mut i = 0;
        while i < 8 {
            bytes[12 + i] = b[i];
            i += 1;
        }
        Self(bytes)
    }

    pub const fn zero() -> Self {
        Self([0u8; 20])
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x")?;
        for b in &self.0[16..] {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x")?;
        for b in &self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

/// 32-byte EVM storage slot key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SlotKey(pub [u8; 32]);

impl SlotKey {
    pub const fn from_u64(slot: u64) -> Self {
        let mut bytes = [0u8; 32];
        let b = slot.to_be_bytes();
        let mut i = 0;
        while i < 8 {
            bytes[24 + i] = b[i];
            i += 1;
        }
        Self(bytes)
    }
}

impl fmt::Debug for SlotKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Slot(0x")?;
        for b in &self.0[28..] {
            write!(f, "{:02x}", b)?;
        }
        write!(f, ")")
    }
}

/// EVM word value (u128 gives large balances & arithmetic without external bigint crates).
pub type Word = u128;

/// EIP-7928 block access index:
/// - `0`: pre-execution system calls
/// - `1..=n`: transactions in block order (1-indexed)
/// - `n + 1`: post-execution system calls
pub type BlockAccessIndex = u64;

/// State of a single Ethereum account.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AccountState {
    pub balance: Word,
    pub nonce: u64,
    pub code: Vec<u8>,
    pub storage: BTreeMap<SlotKey, Word>,
}

/// Full deterministic Ethereum world state.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct WorldState {
    pub accounts: BTreeMap<Address, AccountState>,
}

impl WorldState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_account(&mut self, addr: Address, account: AccountState) {
        self.accounts.insert(addr, account);
    }

    pub fn balance(&self, addr: Address) -> Word {
        self.accounts.get(&addr).map_or(0, |a| a.balance)
    }

    pub fn nonce(&self, addr: Address) -> u64 {
        self.accounts.get(&addr).map_or(0, |a| a.nonce)
    }

    pub fn code(&self, addr: Address) -> &[u8] {
        self.accounts.get(&addr).map_or(&[], |a| a.code.as_slice())
    }

    pub fn storage(&self, addr: Address, slot: SlotKey) -> Word {
        self.accounts
            .get(&addr)
            .and_then(|a| a.storage.get(&slot).copied())
            .unwrap_or(0)
    }

    pub fn set_balance(&mut self, addr: Address, balance: Word) {
        self.accounts.entry(addr).or_default().balance = balance;
    }

    pub fn set_nonce(&mut self, addr: Address, nonce: u64) {
        self.accounts.entry(addr).or_default().nonce = nonce;
    }

    pub fn set_code(&mut self, addr: Address, code: Vec<u8>) {
        self.accounts.entry(addr).or_default().code = code;
    }

    pub fn set_storage(&mut self, addr: Address, slot: SlotKey, value: Word) {
        let acct = self.accounts.entry(addr).or_default();
        if value == 0 {
            acct.storage.remove(&slot);
        } else {
            acct.storage.insert(slot, value);
        }
    }

    /// Canonicalize by stripping zero-valued storage slots so semantic state equality
    /// matches structural equality.
    pub fn canonicalize(&mut self) {
        for acct in self.accounts.values_mut() {
            acct.storage.retain(|_, v| *v != 0);
        }
        self.accounts.retain(|_, acct| {
            acct.balance != 0 || acct.nonce != 0 || !acct.code.is_empty() || !acct.storage.is_empty()
        });
    }

    /// Deterministic FNV-1a 64-bit state commitment hash for quick equivalence reporting.
    pub fn state_root_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        let mix = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= b as u64;
                *h = h.wrapping_mul(0x100000001b3);
            }
        };
        for (addr, acct) in &self.accounts {
            if acct.balance == 0
                && acct.nonce == 0
                && acct.code.is_empty()
                && acct.storage.values().all(|&v| v == 0)
            {
                continue;
            }
            mix(&mut h, &addr.0);
            mix(&mut h, &acct.balance.to_be_bytes());
            mix(&mut h, &acct.nonce.to_be_bytes());
            mix(&mut h, &(acct.code.len() as u64).to_be_bytes());
            mix(&mut h, &acct.code);
            for (slot, &val) in &acct.storage {
                if val != 0 {
                    mix(&mut h, &slot.0);
                    mix(&mut h, &val.to_be_bytes());
                }
            }
        }
        h
    }
}

/// Minimal EVM transaction payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub sender: Address,
    pub to: Option<Address>,
    pub value: Word,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: Word,
    pub data: Vec<u8>,
}

/// Block header context exposed to EVM execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnv {
    pub number: u64,
    pub coinbase: Address,
    pub base_fee: Word,
}

/// Complete state-diff and read footprint produced by executing a single transaction.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TxAccessTrace {
    pub accounts_read: BTreeSet<Address>,
    pub storage_reads: BTreeSet<(Address, SlotKey)>,
    pub balance_writes: BTreeMap<Address, Word>,
    pub nonce_writes: BTreeMap<Address, u64>,
    pub code_writes: BTreeMap<Address, Vec<u8>>,
    pub storage_writes: BTreeMap<(Address, SlotKey), Word>,
}

/// Execution receipt for a single transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxReceipt {
    pub tx_index: BlockAccessIndex,
    pub success: bool,
    pub gas_used: u64,
    pub return_data: Vec<u8>,
    pub revert_reason: Option<String>,
}

/// Combined receipt and access trace from executing a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxExecutionOutcome {
    pub receipt: TxReceipt,
    pub trace: TxAccessTrace,
}
