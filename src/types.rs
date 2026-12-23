use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::crypto::Hash256;
use crate::u256::U256;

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

    pub fn to_u256(&self) -> U256 {
        let mut buf = [0u8; 32];
        buf[12..32].copy_from_slice(&self.0);
        U256::from_be_bytes(buf)
    }

    pub fn from_u256(v: U256) -> Self {
        let be = v.to_be_bytes();
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&be[12..32]);
        Self(addr)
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

    pub fn from_u256(v: U256) -> Self {
        Self(v.to_be_bytes())
    }

    pub fn to_u256(&self) -> U256 {
        U256::from_be_bytes(self.0)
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

/// Full 256-bit Ethereum EVM word, balance, and storage value.
pub type Word = U256;

/// EIP-7928 block access index:
/// - `0`: pre-execution system calls
/// - `1..=n`: transactions in block order (1-indexed)
/// - `n + 1`: post-execution system calls
pub type BlockAccessIndex = u64;

/// Ethereum EVM event log (`LOG0..LOG4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<Hash256>,
    pub data: Vec<u8>,
}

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
        self.accounts.get(&addr).map_or(U256::ZERO, |a| a.balance)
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
            .unwrap_or(U256::ZERO)
    }

    pub fn set_balance(&mut self, addr: Address, balance: impl Into<Word>) {
        self.accounts.entry(addr).or_default().balance = balance.into();
    }

    pub fn set_nonce(&mut self, addr: Address, nonce: u64) {
        self.accounts.entry(addr).or_default().nonce = nonce;
    }

    pub fn set_code(&mut self, addr: Address, code: Vec<u8>) {
        self.accounts.entry(addr).or_default().code = code;
    }

    pub fn set_storage(&mut self, addr: Address, slot: SlotKey, value: impl Into<Word>) {
        let val = value.into();
        let acct = self.accounts.entry(addr).or_default();
        if val.is_zero() {
            acct.storage.remove(&slot);
        } else {
            acct.storage.insert(slot, val);
        }
    }

    /// Canonicalize by stripping zero-valued storage slots and EIP-161 empty accounts
    /// so semantic state equality matches structural equality.
    pub fn canonicalize(&mut self) {
        for acct in self.accounts.values_mut() {
            acct.storage.retain(|_, v| !v.is_zero());
        }
        self.accounts.retain(|_, acct| {
            !acct.balance.is_zero()
                || acct.nonce != 0
                || !acct.code.is_empty()
                || !acct.storage.is_empty()
        });
    }

    /// Compute the real Ethereum Yellow Paper Merkle Patricia Trie (MPT) state root.
    pub fn state_root(&self) -> Hash256 {
        crate::mpt::state_trie_root(self)
    }
}

/// Ethereum transaction payload (supports legacy & EIP-1559 fee fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub sender: Address,
    pub to: Option<Address>,
    pub value: Word,
    pub nonce: u64,
    pub gas_limit: u64,
    /// EIP-1559 `max_fee_per_gas` (or legacy `gas_price`). Must be `>= block.base_fee`.
    pub gas_price: Word,
    pub data: Vec<u8>,
}

/// Block header context exposed to EVM execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEnv {
    pub number: u64,
    pub timestamp: u64,
    pub coinbase: Address,
    pub base_fee: Word,
    pub gas_limit: u64,
    pub chain_id: u64,
}

impl BlockEnv {
    /// Convenience constructor with Ethereum mainnet-style defaults (`gas_limit = 30_000_000`, `chain_id = 1`).
    pub fn new(number: u64, coinbase: Address, base_fee: impl Into<Word>) -> Self {
        Self {
            number,
            timestamp: 1_766_000_012,
            coinbase,
            base_fee: base_fee.into(),
            gas_limit: 30_000_000,
            chain_id: 1,
        }
    }
}

/// Intrinsic transaction validation error (makes the entire block invalid under
/// Ethereum consensus rules — strictly distinct from a runtime EVM `REVERT`!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidTransactionError {
    NonceMismatch {
        tx_index: BlockAccessIndex,
        expected: u64,
        got: u64,
    },
    GasPriceBelowBaseFee {
        tx_index: BlockAccessIndex,
        gas_price: Word,
        base_fee: Word,
    },
    IntrinsicGasTooHigh {
        tx_index: BlockAccessIndex,
        intrinsic_gas: u64,
        gas_limit: u64,
    },
    BlockGasLimitExceeded {
        tx_index: BlockAccessIndex,
        cumulative_gas: u64,
        block_gas_limit: u64,
    },
    InsufficientBalance {
        tx_index: BlockAccessIndex,
        balance: Word,
        required: Word,
    },
    UpfrontCostOverflow {
        tx_index: BlockAccessIndex,
    },
    /// EIP-2681: a sender whose nonce is already `2^64 - 1` cannot send another transaction.
    NonceMaxValue {
        tx_index: BlockAccessIndex,
    },
}

/// Complete state-diff and read footprint produced by executing a single transaction or system call.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TxAccessTrace {
    pub accounts_read: BTreeSet<Address>,
    pub storage_reads: BTreeSet<(Address, SlotKey)>,
    pub balance_writes: BTreeMap<Address, Word>,
    pub nonce_writes: BTreeMap<Address, u64>,
    pub code_writes: BTreeMap<Address, Vec<u8>>,
    pub storage_writes: BTreeMap<(Address, SlotKey), Word>,
}

/// Execution receipt for a single valid transaction (committed or runtime-reverted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxReceipt {
    pub tx_index: BlockAccessIndex,
    pub success: bool,
    pub gas_used: u64,
    pub return_data: Vec<u8>,
    pub logs: Vec<Log>,
    pub revert_reason: Option<String>,
}

/// Combined receipt and access trace from executing a valid transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxExecutionOutcome {
    pub receipt: TxReceipt,
    pub trace: TxAccessTrace,
}
