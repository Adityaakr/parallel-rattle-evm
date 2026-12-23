//! Prototype Ethereum EVM executor with exact EIP-7928 access tracking.
//!
//! This is a **prototype subset** of the EVM, written to exercise the EIP-7928
//! parallel-validation pipeline. It is not a complete or consensus-correct EVM:
//! several Cancun opcodes, all precompiles, gas refunds and some gas rules are
//! missing (see `docs/audit.md` and the README's "Known limits"). What it does have:
//!
//! - 256-bit `U256` arithmetic, comparison, bitwise and shift opcodes
//! - Separation of **intrinsic transaction validity** (`Err(InvalidTransactionError)`,
//!   invalidating the block) from **runtime failures** (`Ok` with `receipt.success = false`)
//! - EIP-2028 calldata intrinsic gas and EIP-1559-style base fee / priority fee accounting
//! - EIP-2929 warm/cold storage and account access costs (warm sets are not reverted)
//! - EIP-1153 transient storage (`TLOAD`/`TSTORE`, transaction-scoped, reverted on failure)
//! - `PUSH0`..`PUSH32`, `DUP1..DUP16`, `SWAP1..SWAP16`, 1024-item stack limit
//! - Byte-addressed memory (`MLOAD`, `MSTORE`, `MSTORE8`, `MSIZE`) with quadratic gas
//! - `KECCAK256`, `LOG0..LOG4`, `CALL`, `DELEGATECALL`, `STATICCALL` (with write protection)
//! - Contract creation by transaction only (no `CREATE`/`CREATE2` opcodes), with the
//!   Yellow Paper address formula `keccak256(rlp([sender, nonce]))[12..32]`
//! - `JUMPDEST` analysis that skips `PUSH1..PUSH32` immediate bytes

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{keccak256, Hash256};
use crate::encoding::{rlp_encode_bytes, rlp_encode_list, rlp_encode_u64};
use crate::types::{
    Address, BlockAccessIndex, BlockEnv, InvalidTransactionError, Log, SlotKey, Transaction,
    TxAccessTrace, TxExecutionOutcome, TxReceipt, Word, WorldState,
};
use crate::u256::U256;

/// Standard Ethereum EVM opcodes.
pub mod op {
    pub const STOP: u8 = 0x00;
    pub const ADD: u8 = 0x01;
    pub const MUL: u8 = 0x02;
    pub const SUB: u8 = 0x03;
    pub const DIV: u8 = 0x04;
    pub const SDIV: u8 = 0x05;
    pub const MOD: u8 = 0x06;
    pub const SMOD: u8 = 0x07;
    pub const ADDMOD: u8 = 0x08;
    pub const MULMOD: u8 = 0x09;
    pub const EXP: u8 = 0x0a;
    pub const SIGNEXTEND: u8 = 0x0b;

    pub const LT: u8 = 0x10;
    pub const GT: u8 = 0x11;
    pub const SLT: u8 = 0x12;
    pub const SGT: u8 = 0x13;
    pub const EQ: u8 = 0x14;
    pub const ISZERO: u8 = 0x15;
    pub const AND: u8 = 0x16;
    pub const OR: u8 = 0x17;
    pub const XOR: u8 = 0x18;
    pub const NOT: u8 = 0x19;
    pub const BYTE: u8 = 0x1a;
    pub const SHL: u8 = 0x1b;
    pub const SHR: u8 = 0x1c;
    pub const SAR: u8 = 0x1d;

    pub const KECCAK256: u8 = 0x20;

    pub const ADDRESS: u8 = 0x30;
    pub const BALANCE: u8 = 0x31;
    pub const ORIGIN: u8 = 0x32;
    pub const CALLER: u8 = 0x33;
    pub const CALLVALUE: u8 = 0x34;
    pub const CALLDATALOAD: u8 = 0x35;
    pub const CALLDATASIZE: u8 = 0x36;
    pub const CALLDATACOPY: u8 = 0x37;
    pub const CODESIZE: u8 = 0x38;
    pub const CODECOPY: u8 = 0x39;
    pub const GASPRICE: u8 = 0x3a;
    pub const EXTCODESIZE: u8 = 0x3b;
    pub const RETURNDATASIZE: u8 = 0x3d;
    pub const RETURNDATACOPY: u8 = 0x3e;
    pub const EXTCODEHASH: u8 = 0x3f;

    pub const COINBASE: u8 = 0x41;
    pub const TIMESTAMP: u8 = 0x42;
    pub const NUMBER: u8 = 0x43;
    pub const GASLIMIT: u8 = 0x45;
    pub const CHAINID: u8 = 0x46;
    pub const SELFBALANCE: u8 = 0x47;
    pub const BASEFEE: u8 = 0x48;

    pub const POP: u8 = 0x50;
    pub const MLOAD: u8 = 0x51;
    pub const MSTORE: u8 = 0x52;
    pub const MSTORE8: u8 = 0x53;
    pub const SLOAD: u8 = 0x54;
    pub const SSTORE: u8 = 0x55;
    pub const JUMP: u8 = 0x56;
    pub const JUMPI: u8 = 0x57;
    pub const PC: u8 = 0x58;
    pub const MSIZE: u8 = 0x59;
    pub const GAS: u8 = 0x5a;
    pub const JUMPDEST: u8 = 0x5b;
    pub const TLOAD: u8 = 0x5c;
    pub const TSTORE: u8 = 0x5d;
    pub const PUSH0: u8 = 0x5f;
    pub const PUSH1: u8 = 0x60;
    pub const PUSH8: u8 = 0x67;
    pub const PUSH32: u8 = 0x7f;
    pub const DUP1: u8 = 0x80;
    pub const DUP2: u8 = 0x81;
    pub const DUP16: u8 = 0x8f;
    pub const SWAP1: u8 = 0x90;
    pub const SWAP16: u8 = 0x9f;

    pub const LOG0: u8 = 0xa0;
    pub const LOG4: u8 = 0xa4;

    pub const CALL: u8 = 0xf1;
    pub const RETURN: u8 = 0xf3;
    pub const DELEGATECALL: u8 = 0xf4;
    pub const STATICCALL: u8 = 0xfa;
    pub const REVERT: u8 = 0xfd;
    pub const INVALID: u8 = 0xfe;
}

/// Abstract read-only state provider so the exact same EVM runs identically over
/// sequential `WorldState` and parallel `TxPreStateView`.
pub trait StateReader {
    fn balance(&self, addr: Address) -> Word;
    fn nonce(&self, addr: Address) -> u64;
    fn code(&self, addr: Address) -> &[u8];
    fn storage(&self, addr: Address, slot: SlotKey) -> Word;
}

impl StateReader for WorldState {
    fn balance(&self, addr: Address) -> Word {
        WorldState::balance(self, addr)
    }

    fn nonce(&self, addr: Address) -> u64 {
        WorldState::nonce(self, addr)
    }

    fn code(&self, addr: Address) -> &[u8] {
        WorldState::code(self, addr)
    }

    fn storage(&self, addr: Address, slot: SlotKey) -> Word {
        WorldState::storage(self, addr, slot)
    }
}

impl<'a> StateReader for crate::plan::TxPreStateView<'a> {
    fn balance(&self, addr: Address) -> Word {
        crate::plan::TxPreStateView::balance(self, addr)
    }

    fn nonce(&self, addr: Address) -> u64 {
        crate::plan::TxPreStateView::nonce(self, addr)
    }

    fn code(&self, addr: Address) -> &[u8] {
        crate::plan::TxPreStateView::code(self, addr)
    }

    fn storage(&self, addr: Address, slot: SlotKey) -> Word {
        crate::plan::TxPreStateView::storage(self, addr, slot)
    }
}

const TX_BASE_GAS: u64 = 21_000;
const TX_CREATE_GAS: u64 = 32_000;
const CALLDATA_ZERO_GAS: u64 = 4;
const CALLDATA_NONZERO_GAS: u64 = 16;
const COLD_SLOAD_GAS: u64 = 2_100;
const WARM_STORAGE_READ_GAS: u64 = 100;
const COLD_ACCOUNT_ACCESS_GAS: u64 = 2_600;
const SSTORE_SET_GAS: u64 = 20_000;
const SSTORE_RESET_GAS: u64 = 2_900;
const MAX_STACK_DEPTH: usize = 1024;
/// Nested-call limit. Ethereum allows 1024; this prototype stops at 64 because each
/// nested frame is a native recursion of `run_frame` (see `EVM_THREAD_STACK_BYTES`).
const MAX_CALL_DEPTH: usize = 64;

/// Stack size for any thread that runs [`execute_tx`]. Unoptimised (debug) builds use
/// roughly 50 KiB of native stack per nested EVM call, so `MAX_CALL_DEPTH` frames need
/// about 3 MiB, more than the 2 MiB that `std::thread::spawn` gives by default. A stack
/// overflow aborts the process, so the parallel executor and the web server spawn their
/// threads with this size.
pub const EVM_THREAD_STACK_BYTES: usize = 16 << 20;

/// Compute EIP-2028 intrinsic gas for a transaction.
pub fn intrinsic_gas(tx: &Transaction) -> u64 {
    let mut gas = TX_BASE_GAS;
    if tx.to.is_none() {
        gas = gas.saturating_add(TX_CREATE_GAS);
    }
    for &b in &tx.data {
        gas = gas.saturating_add(if b == 0 {
            CALLDATA_ZERO_GAS
        } else {
            CALLDATA_NONZERO_GAS
        });
    }
    gas
}

/// Official Ethereum Yellow Paper `CREATE` address formula:
/// `keccak256(rlp([sender, nonce]))[12..32]`.
pub fn create_address(sender: Address, nonce: u64) -> Address {
    let mut payload = Vec::new();
    rlp_encode_bytes(&sender.0, &mut payload);
    rlp_encode_u64(nonce, &mut payload);
    let mut encoded = Vec::new();
    rlp_encode_list(&payload, &mut encoded);
    let digest = keccak256(&encoded);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest.0[12..32]);
    Address(addr)
}

/// One undo record: the value a staged map held for a key before a write.
///
/// `None` means the key was absent (so undoing removes it again).
enum JournalEntry {
    Balance(Address, Option<Word>),
    Nonce(Address, Option<u64>),
    Code(Address, Option<Vec<u8>>),
    Storage((Address, SlotKey), Option<Word>),
    Transient((Address, SlotKey), Option<Word>),
}

/// Snapshot of revertible state inside a transaction or nested sub-call.
///
/// Taking a snapshot is O(1): it records the journal and log lengths. Reverting
/// undoes only the writes made since then. (An earlier version cloned every staged
/// map on every CALL, which made a block of nested calls quadratic in its writes.)
#[derive(Clone, Copy)]
struct OverlaySnapshot {
    journal_len: usize,
    logs_len: usize,
}

/// Overlay tracking reads, staged writes, EIP-2929 warm sets, EIP-1153 transient storage, and logs.
struct TxOverlay<'a, S: StateReader> {
    base: &'a S,
    trace: TxAccessTrace,
    staged_balances: BTreeMap<Address, Word>,
    staged_nonces: BTreeMap<Address, u64>,
    staged_code: BTreeMap<Address, Vec<u8>>,
    staged_storage: BTreeMap<(Address, SlotKey), Word>,
    transient_storage: BTreeMap<(Address, SlotKey), Word>,
    journal: Vec<JournalEntry>,
    warm_accounts: BTreeSet<Address>,
    warm_slots: BTreeSet<(Address, SlotKey)>,
    logs: Vec<Log>,
}

impl<'a, S: StateReader> TxOverlay<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            trace: TxAccessTrace::default(),
            staged_balances: BTreeMap::new(),
            staged_nonces: BTreeMap::new(),
            staged_code: BTreeMap::new(),
            staged_storage: BTreeMap::new(),
            transient_storage: BTreeMap::new(),
            journal: Vec::new(),
            warm_accounts: BTreeSet::new(),
            warm_slots: BTreeSet::new(),
            logs: Vec::new(),
        }
    }

    fn snapshot(&self) -> OverlaySnapshot {
        OverlaySnapshot {
            journal_len: self.journal.len(),
            logs_len: self.logs.len(),
        }
    }

    fn revert_to(&mut self, snap: OverlaySnapshot) {
        fn restore<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, prev: Option<V>) {
            match prev {
                Some(v) => {
                    map.insert(key, v);
                }
                None => {
                    map.remove(&key);
                }
            }
        }
        while self.journal.len() > snap.journal_len {
            match self.journal.pop() {
                Some(JournalEntry::Balance(k, prev)) => restore(&mut self.staged_balances, k, prev),
                Some(JournalEntry::Nonce(k, prev)) => restore(&mut self.staged_nonces, k, prev),
                Some(JournalEntry::Code(k, prev)) => restore(&mut self.staged_code, k, prev),
                Some(JournalEntry::Storage(k, prev)) => restore(&mut self.staged_storage, k, prev),
                Some(JournalEntry::Transient(k, prev)) => {
                    restore(&mut self.transient_storage, k, prev)
                }
                None => break,
            }
        }
        self.logs.truncate(snap.logs_len);
    }

    fn warm_account_cost(&mut self, addr: Address) -> u64 {
        if self.warm_accounts.insert(addr) {
            COLD_ACCOUNT_ACCESS_GAS
        } else {
            WARM_STORAGE_READ_GAS
        }
    }

    fn warm_slot_cost(&mut self, addr: Address, slot: SlotKey) -> u64 {
        if self.warm_slots.insert((addr, slot)) {
            COLD_SLOAD_GAS
        } else {
            WARM_STORAGE_READ_GAS
        }
    }

    fn read_balance(&mut self, addr: Address) -> Word {
        self.trace.accounts_read.insert(addr);
        self.staged_balances
            .get(&addr)
            .copied()
            .unwrap_or_else(|| self.base.balance(addr))
    }

    fn read_nonce(&mut self, addr: Address) -> u64 {
        self.trace.accounts_read.insert(addr);
        self.staged_nonces
            .get(&addr)
            .copied()
            .unwrap_or_else(|| self.base.nonce(addr))
    }

    fn read_code(&mut self, addr: Address) -> Vec<u8> {
        self.trace.accounts_read.insert(addr);
        self.staged_code
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| self.base.code(addr).to_vec())
    }

    fn read_storage(&mut self, addr: Address, slot: SlotKey) -> Word {
        self.trace.accounts_read.insert(addr);
        self.trace.storage_reads.insert((addr, slot));
        self.staged_storage
            .get(&(addr, slot))
            .copied()
            .unwrap_or_else(|| self.base.storage(addr, slot))
    }

    fn write_balance(&mut self, addr: Address, val: Word) {
        self.trace.accounts_read.insert(addr);
        let prev = self.staged_balances.insert(addr, val);
        self.journal.push(JournalEntry::Balance(addr, prev));
    }

    fn write_nonce(&mut self, addr: Address, val: u64) {
        self.trace.accounts_read.insert(addr);
        let prev = self.staged_nonces.insert(addr, val);
        self.journal.push(JournalEntry::Nonce(addr, prev));
    }

    fn write_code(&mut self, addr: Address, code: Vec<u8>) {
        self.trace.accounts_read.insert(addr);
        let prev = self.staged_code.insert(addr, code);
        self.journal.push(JournalEntry::Code(addr, prev));
    }

    fn write_storage(&mut self, addr: Address, slot: SlotKey, val: Word) {
        self.trace.accounts_read.insert(addr);
        self.trace.storage_reads.insert((addr, slot));
        let prev = self.staged_storage.insert((addr, slot), val);
        self.journal.push(JournalEntry::Storage((addr, slot), prev));
    }

    fn write_transient(&mut self, addr: Address, slot: SlotKey, val: Word) {
        let prev = self.transient_storage.insert((addr, slot), val);
        self.journal.push(JournalEntry::Transient((addr, slot), prev));
    }

    fn into_trace_and_logs(mut self) -> (TxAccessTrace, Vec<Log>) {
        for (addr, val) in self.staged_balances {
            if val != self.base.balance(addr) {
                self.trace.balance_writes.insert(addr, val);
            }
        }
        for (addr, val) in self.staged_nonces {
            if val != self.base.nonce(addr) {
                self.trace.nonce_writes.insert(addr, val);
            }
        }
        for (addr, code) in self.staged_code {
            if code.as_slice() != self.base.code(addr) {
                self.trace.code_writes.insert(addr, code);
            }
        }
        for ((addr, slot), val) in self.staged_storage {
            if val != self.base.storage(addr, slot) {
                self.trace.storage_writes.insert((addr, slot), val);
            }
        }
        (self.trace, self.logs)
    }
}

/// Pre-compute valid `JUMPDEST` offsets, skipping immediate bytes of `PUSH1..PUSH32`.
fn analyze_jumpdests(code: &[u8]) -> Vec<bool> {
    let mut valid = vec![false; code.len()];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == op::JUMPDEST {
            valid[i] = true;
            i += 1;
        } else if (op::PUSH1..=op::PUSH32).contains(&op) {
            let push_bytes = (op - op::PUSH1 + 1) as usize;
            i += 1 + push_bytes;
        } else {
            i += 1;
        }
    }
    valid
}

/// Quadratic EVM memory expansion cost helper.
fn memory_cost_words(words: u64) -> u64 {
    words
        .saturating_mul(3)
        .saturating_add(words.saturating_mul(words) / 512)
}

fn ensure_memory(mem: &mut Vec<u8>, offset: usize, size: usize) -> Option<u64> {
    if size == 0 {
        return Some(0);
    }
    let end = offset.checked_add(size)?;
    // Cap per-call memory at 4 MiB to keep fuzz/hostile tests safe.
    if end > 4 * 1024 * 1024 {
        return None;
    }
    let old_words = (mem.len() as u64).div_ceil(32);
    let new_words = (end as u64).div_ceil(32);
    if new_words > old_words {
        let cost = memory_cost_words(new_words).saturating_sub(memory_cost_words(old_words));
        mem.resize((new_words as usize) * 32, 0);
        Some(cost)
    } else {
        Some(0)
    }
}

/// Borrow `len` bytes of memory at `offset`.
///
/// A zero-length access never touches memory (and never expands it), so its
/// offset may point anywhere, including far past the end. Solidity emits such
/// accesses routinely, e.g. `to.call{value: v}("")` passes `argsOffset = 0x80,
/// argsSize = 0` with empty memory. Callers must have run `ensure_memory` for
/// non-zero lengths first.
fn mem_slice(memory: &[u8], offset: usize, len: usize) -> &[u8] {
    if len == 0 {
        &[]
    } else {
        &memory[offset..offset + len]
    }
}

struct CallFrame<'a> {
    address: Address,
    caller: Address,
    origin: Address,
    value: Word,
    calldata: &'a [u8],
    code: Vec<u8>,
    gas_limit: u64,
    is_static: bool,
    depth: usize,
}

struct FrameResult {
    success: bool,
    gas_used: u64,
    return_data: Vec<u8>,
    revert_reason: Option<String>,
}

/// Execute a single Ethereum transaction deterministically against any `StateReader`.
///
/// Run it on a thread with at least [`EVM_THREAD_STACK_BYTES`] of stack (the main
/// thread's 8 MiB is also enough): deeply nested calls recurse natively.
///
/// Returns `Err(InvalidTransactionError)` if intrinsic transaction validation fails
/// (nonce mismatch, `gas_price < base_fee`, `gas_limit < intrinsic_gas`, or insufficient
/// balance). Runtime failures (`REVERT`, OOG, invalid opcode/jump) return `Ok` with
/// `receipt.success == false`, preserving nonce increment and gas payment.
pub fn execute_tx<S: StateReader>(
    state: &S,
    env: &BlockEnv,
    tx: &Transaction,
    tx_index: BlockAccessIndex,
) -> Result<TxExecutionOutcome, InvalidTransactionError> {
    let mut overlay = TxOverlay::new(state);
    overlay.warm_accounts.insert(tx.sender);
    overlay.warm_accounts.insert(env.coinbase);
    if let Some(target) = tx.to {
        overlay.warm_accounts.insert(target);
    }

    let sender_nonce = overlay.read_nonce(tx.sender);
    if sender_nonce == u64::MAX {
        return Err(InvalidTransactionError::NonceMaxValue { tx_index });
    }
    if tx.nonce != sender_nonce {
        return Err(InvalidTransactionError::NonceMismatch {
            tx_index,
            expected: sender_nonce,
            got: tx.nonce,
        });
    }

    if tx.gas_price < env.base_fee {
        return Err(InvalidTransactionError::GasPriceBelowBaseFee {
            tx_index,
            gas_price: tx.gas_price,
            base_fee: env.base_fee,
        });
    }

    let req_intrinsic = intrinsic_gas(tx);
    if tx.gas_limit < req_intrinsic {
        return Err(InvalidTransactionError::IntrinsicGasTooHigh {
            tx_index,
            intrinsic_gas: req_intrinsic,
            gas_limit: tx.gas_limit,
        });
    }

    let max_fee = U256::from_u64(tx.gas_limit)
        .checked_mul(tx.gas_price)
        .ok_or(InvalidTransactionError::UpfrontCostOverflow { tx_index })?;
    let upfront_cost = max_fee
        .checked_add(tx.value)
        .ok_or(InvalidTransactionError::UpfrontCostOverflow { tx_index })?;

    let sender_balance = overlay.read_balance(tx.sender);
    if sender_balance < upfront_cost {
        return Err(InvalidTransactionError::InsufficientBalance {
            tx_index,
            balance: sender_balance,
            required: upfront_cost,
        });
    }

    // Deduct upfront gas & increment sender nonce (never reverted on runtime failure).
    overlay.write_nonce(tx.sender, sender_nonce + 1);
    overlay.write_balance(tx.sender, sender_balance - max_fee);

    let pre_call_snap = overlay.snapshot();
    let mut gas_used = req_intrinsic;
    let exec_budget = tx.gas_limit - req_intrinsic;
    let mut success = true;
    let mut return_data = Vec::new();
    let mut revert_reason = None;

    match tx.to {
        None => {
            // Contract creation: execute `tx.data` as initcode; deploy returned bytes as runtime code.
            let deployed = create_address(tx.sender, sender_nonce);
            overlay.warm_accounts.insert(deployed);

            let sb = overlay.read_balance(tx.sender);
            overlay.write_balance(tx.sender, sb - tx.value);
            let db = overlay.read_balance(deployed);
            overlay.write_balance(deployed, db.saturating_add(tx.value));
            overlay.write_nonce(deployed, 1);

            let frame_res = run_frame(
                CallFrame {
                    address: deployed,
                    caller: tx.sender,
                    origin: tx.sender,
                    value: tx.value,
                    calldata: &[],
                    code: tx.data.clone(),
                    gas_limit: exec_budget,
                    is_static: false,
                    depth: 0,
                },
                env,
                tx.gas_price,
                &mut overlay,
            );
            gas_used = gas_used.saturating_add(frame_res.gas_used);
            if frame_res.success {
                let code_deposit_gas = (frame_res.return_data.len() as u64).saturating_mul(200);
                if gas_used.saturating_add(code_deposit_gas) > tx.gas_limit {
                    gas_used = tx.gas_limit;
                    success = false;
                    revert_reason = Some("out of gas during contract code deposit".to_string());
                } else {
                    gas_used += code_deposit_gas;
                    overlay.write_code(deployed, frame_res.return_data);
                    return_data = deployed.0.to_vec();
                }
            } else {
                success = false;
                return_data = frame_res.return_data;
                revert_reason = frame_res.revert_reason;
            }
        }
        Some(target) => {
            let sb = overlay.read_balance(tx.sender);
            overlay.write_balance(tx.sender, sb - tx.value);
            let tb = overlay.read_balance(target);
            overlay.write_balance(target, tb.saturating_add(tx.value));

            let code = overlay.read_code(target);
            if !code.is_empty() {
                let frame_res = run_frame(
                    CallFrame {
                        address: target,
                        caller: tx.sender,
                        origin: tx.sender,
                        value: tx.value,
                        calldata: &tx.data,
                        code,
                        gas_limit: exec_budget,
                        is_static: false,
                        depth: 0,
                    },
                    env,
                    tx.gas_price,
                    &mut overlay,
                );
                gas_used = gas_used.saturating_add(frame_res.gas_used);
                success = frame_res.success;
                return_data = frame_res.return_data;
                revert_reason = frame_res.revert_reason;
            }
        }
    }

    if !success {
        overlay.revert_to(pre_call_snap);
    }

    // Refund unused gas to sender & pay priority fee (tip above base_fee) to coinbase.
    let unused_gas = tx.gas_limit.saturating_sub(gas_used);
    let refund = U256::from_u64(unused_gas).saturating_mul(tx.gas_price);
    let sender_post = overlay.read_balance(tx.sender);
    overlay.write_balance(tx.sender, sender_post.saturating_add(refund));

    let priority_fee = tx.gas_price.saturating_sub(env.base_fee);
    let coinbase_tip = U256::from_u64(gas_used).saturating_mul(priority_fee);
    if !coinbase_tip.is_zero() {
        let cb = overlay.read_balance(env.coinbase);
        overlay.write_balance(env.coinbase, cb.saturating_add(coinbase_tip));
    }

    let (trace, logs) = overlay.into_trace_and_logs();
    Ok(TxExecutionOutcome {
        receipt: TxReceipt {
            tx_index,
            success,
            gas_used,
            return_data,
            logs,
            revert_reason,
        },
        trace,
    })
}

fn run_frame<S: StateReader>(
    frame: CallFrame<'_>,
    env: &BlockEnv,
    gas_price: Word,
    overlay: &mut TxOverlay<'_, S>,
) -> FrameResult {
    let jumpdests = analyze_jumpdests(&frame.code);
    let mut stack: Vec<U256> = Vec::with_capacity(64);
    let mut memory: Vec<u8> = Vec::new();
    let mut last_returndata: Vec<u8> = Vec::new();
    let mut pc: usize = 0;
    let mut gas_used: u64 = 0;

    macro_rules! fail_oog {
        () => {
            return FrameResult {
                success: false,
                gas_used: frame.gas_limit,
                return_data: Vec::new(),
                revert_reason: Some("out of gas".to_string()),
            }
        };
    }

    macro_rules! charge {
        ($cost:expr) => {
            let c: u64 = $cost;
            if gas_used.saturating_add(c) > frame.gas_limit {
                fail_oog!();
            }
            gas_used += c;
        };
    }

    macro_rules! fail_err {
        ($msg:expr) => {
            return FrameResult {
                success: false,
                gas_used: frame.gas_limit,
                return_data: Vec::new(),
                revert_reason: Some($msg.to_string()),
            }
        };
    }

    macro_rules! pop {
        () => {
            match stack.pop() {
                Some(v) => v,
                None => fail_err!("stack underflow"),
            }
        };
    }

    macro_rules! push {
        ($val:expr) => {
            if stack.len() >= MAX_STACK_DEPTH {
                fail_err!("stack overflow");
            }
            stack.push($val);
        };
    }

    macro_rules! mem_expand {
        ($off:expr, $len:expr) => {
            match ensure_memory(&mut memory, $off, $len) {
                Some(cost) => {
                    charge!(cost);
                }
                None => fail_oog!(),
            }
        };
    }

    while pc < frame.code.len() {
        let cur_pc = pc;
        let opcode = frame.code[pc];
        pc += 1;

        match opcode {
            op::STOP => {
                return FrameResult {
                    success: true,
                    gas_used,
                    return_data: Vec::new(),
                    revert_reason: None,
                };
            }
            op::ADD => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_add(b));
            }
            op::MUL => {
                charge!(5);
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_mul(b));
            }
            op::SUB => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_sub(b));
            }
            op::DIV => {
                charge!(5);
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_div(b));
            }
            op::SDIV => {
                charge!(5);
                let a = pop!();
                let b = pop!();
                push!(a.sdiv(b));
            }
            op::MOD => {
                charge!(5);
                let a = pop!();
                let b = pop!();
                push!(a.wrapping_rem(b));
            }
            op::SMOD => {
                charge!(5);
                let a = pop!();
                let b = pop!();
                push!(a.smod(b));
            }
            op::ADDMOD => {
                charge!(8);
                let a = pop!();
                let b = pop!();
                let n = pop!();
                push!(a.addmod(b, n));
            }
            op::MULMOD => {
                charge!(8);
                let a = pop!();
                let b = pop!();
                let n = pop!();
                push!(a.mulmod(b, n));
            }
            op::EXP => {
                let base = pop!();
                let exp = pop!();
                let exp_bytes = exp.to_be_minimal().len() as u64;
                charge!(10u64.saturating_add(50u64.saturating_mul(exp_bytes)));
                push!(base.wrapping_pow(exp));
            }
            op::SIGNEXTEND => {
                charge!(5);
                let k = pop!();
                let x = pop!();
                push!(U256::signextend(k, x));
            }
            op::LT => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(U256::from_u64(u64::from(a < b)));
            }
            op::GT => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(U256::from_u64(u64::from(a > b)));
            }
            op::SLT => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(U256::from_u64(u64::from(a.slt(b))));
            }
            op::SGT => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(U256::from_u64(u64::from(a.sgt(b))));
            }
            op::EQ => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(U256::from_u64(u64::from(a == b)));
            }
            op::ISZERO => {
                charge!(3);
                let a = pop!();
                push!(U256::from_u64(u64::from(a.is_zero())));
            }
            op::AND => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(a & b);
            }
            op::OR => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(a | b);
            }
            op::XOR => {
                charge!(3);
                let a = pop!();
                let b = pop!();
                push!(a ^ b);
            }
            op::NOT => {
                charge!(3);
                let a = pop!();
                push!(!a);
            }
            op::BYTE => {
                charge!(3);
                let i = pop!();
                let x = pop!();
                push!(U256::evm_byte(i, x));
            }
            op::SHL => {
                charge!(3);
                let shift = pop!();
                let val = pop!();
                push!(if shift >= U256::from_u64(256) {
                    U256::ZERO
                } else {
                    val.shl_bits(shift.as_usize())
                });
            }
            op::SHR => {
                charge!(3);
                let shift = pop!();
                let val = pop!();
                push!(if shift >= U256::from_u64(256) {
                    U256::ZERO
                } else {
                    val.shr_bits(shift.as_usize())
                });
            }
            op::SAR => {
                charge!(3);
                let shift = pop!();
                let val = pop!();
                push!(if shift >= U256::from_u64(256) {
                    val.sar_bits(256)
                } else {
                    val.sar_bits(shift.as_usize())
                });
            }
            op::KECCAK256 => {
                let offset = pop!();
                let size = pop!();
                if !offset.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (off, len) = (offset.as_usize(), size.as_usize());
                let words = (len as u64).div_ceil(32);
                charge!(30u64.saturating_add(6u64.saturating_mul(words)));
                mem_expand!(off, len);
                let h = keccak256(mem_slice(&memory, off, len));
                push!(U256::from_be_bytes(h.0));
            }
            op::ADDRESS => {
                charge!(2);
                push!(frame.address.to_u256());
            }
            op::BALANCE => {
                let addr = Address::from_u256(pop!());
                let cost = overlay.warm_account_cost(addr);
                charge!(cost);
                push!(overlay.read_balance(addr));
            }
            op::ORIGIN => {
                charge!(2);
                push!(frame.origin.to_u256());
            }
            op::CALLER => {
                charge!(2);
                push!(frame.caller.to_u256());
            }
            op::CALLVALUE => {
                charge!(2);
                push!(frame.value);
            }
            op::CALLDATALOAD => {
                charge!(3);
                let off_u = pop!();
                let mut word = [0u8; 32];
                if off_u.fits_usize() {
                    let off = off_u.as_usize();
                    for (i, w) in word.iter_mut().enumerate() {
                        if let Some(&b) = frame.calldata.get(off.saturating_add(i)) {
                            *w = b;
                        }
                    }
                }
                push!(U256::from_be_bytes(word));
            }
            op::CALLDATASIZE => {
                charge!(2);
                push!(U256::from_u64(frame.calldata.len() as u64));
            }
            op::CALLDATACOPY => {
                let dest = pop!();
                let src = pop!();
                let size = pop!();
                if !dest.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (d, len) = (dest.as_usize(), size.as_usize());
                charge!(3u64.saturating_add(3u64.saturating_mul((len as u64).div_ceil(32))));
                mem_expand!(d, len);
                let s = if src.fits_usize() {
                    src.as_usize()
                } else {
                    usize::MAX
                };
                for i in 0..len {
                    memory[d + i] = frame.calldata.get(s.saturating_add(i)).copied().unwrap_or(0);
                }
            }
            op::CODESIZE => {
                charge!(2);
                push!(U256::from_u64(frame.code.len() as u64));
            }
            op::CODECOPY => {
                let dest = pop!();
                let src = pop!();
                let size = pop!();
                if !dest.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (d, len) = (dest.as_usize(), size.as_usize());
                charge!(3u64.saturating_add(3u64.saturating_mul((len as u64).div_ceil(32))));
                mem_expand!(d, len);
                let s = if src.fits_usize() {
                    src.as_usize()
                } else {
                    usize::MAX
                };
                for i in 0..len {
                    memory[d + i] = frame.code.get(s.saturating_add(i)).copied().unwrap_or(0);
                }
            }
            op::GASPRICE => {
                charge!(2);
                push!(gas_price);
            }
            op::EXTCODESIZE => {
                let addr = Address::from_u256(pop!());
                let cost = overlay.warm_account_cost(addr);
                charge!(cost);
                let c = overlay.read_code(addr);
                push!(U256::from_u64(c.len() as u64));
            }
            op::RETURNDATASIZE => {
                charge!(2);
                push!(U256::from_u64(last_returndata.len() as u64));
            }
            op::RETURNDATACOPY => {
                let dest = pop!();
                let src = pop!();
                let size = pop!();
                if !dest.fits_usize() || !src.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (d, s, len) = (dest.as_usize(), src.as_usize(), size.as_usize());
                if s.saturating_add(len) > last_returndata.len() {
                    fail_err!("returndatacopy out of bounds");
                }
                charge!(3u64.saturating_add(3u64.saturating_mul((len as u64).div_ceil(32))));
                mem_expand!(d, len);
                if len > 0 {
                    memory[d..d + len].copy_from_slice(&last_returndata[s..s + len]);
                }
            }
            op::EXTCODEHASH => {
                let addr = Address::from_u256(pop!());
                let cost = overlay.warm_account_cost(addr);
                charge!(cost);
                let c = overlay.read_code(addr);
                let hash = if c.is_empty()
                    && overlay.read_balance(addr).is_zero()
                    && overlay.read_nonce(addr) == 0
                {
                    Hash256::ZERO
                } else {
                    keccak256(&c)
                };
                push!(U256::from_be_bytes(hash.0));
            }
            op::COINBASE => {
                charge!(2);
                push!(env.coinbase.to_u256());
            }
            op::TIMESTAMP => {
                charge!(2);
                push!(U256::from_u64(env.timestamp));
            }
            op::NUMBER => {
                charge!(2);
                push!(U256::from_u64(env.number));
            }
            op::GASLIMIT => {
                charge!(2);
                push!(U256::from_u64(env.gas_limit));
            }
            op::CHAINID => {
                charge!(2);
                push!(U256::from_u64(env.chain_id));
            }
            op::SELFBALANCE => {
                charge!(5);
                push!(overlay.read_balance(frame.address));
            }
            op::BASEFEE => {
                charge!(2);
                push!(env.base_fee);
            }
            op::POP => {
                charge!(2);
                let _ = pop!();
            }
            op::MLOAD => {
                charge!(3);
                let offset = pop!();
                if !offset.fits_usize() {
                    fail_oog!();
                }
                let off = offset.as_usize();
                mem_expand!(off, 32);
                let mut buf = [0u8; 32];
                buf.copy_from_slice(&memory[off..off + 32]);
                push!(U256::from_be_bytes(buf));
            }
            op::MSTORE => {
                charge!(3);
                let offset = pop!();
                let val = pop!();
                if !offset.fits_usize() {
                    fail_oog!();
                }
                let off = offset.as_usize();
                mem_expand!(off, 32);
                memory[off..off + 32].copy_from_slice(&val.to_be_bytes());
            }
            op::MSTORE8 => {
                charge!(3);
                let offset = pop!();
                let val = pop!();
                if !offset.fits_usize() {
                    fail_oog!();
                }
                let off = offset.as_usize();
                mem_expand!(off, 1);
                memory[off] = (val.as_u64() & 0xff) as u8;
            }
            op::SLOAD => {
                let slot = SlotKey::from_u256(pop!());
                let cost = overlay.warm_slot_cost(frame.address, slot);
                charge!(cost);
                push!(overlay.read_storage(frame.address, slot));
            }
            op::SSTORE => {
                if frame.is_static {
                    fail_err!("state modification in static call");
                }
                let slot = SlotKey::from_u256(pop!());
                let new_val = pop!();
                let cur_val = overlay.read_storage(frame.address, slot);
                let cold_extra = if overlay.warm_slots.insert((frame.address, slot)) {
                    COLD_SLOAD_GAS
                } else {
                    0
                };
                let base_cost = if cur_val == new_val {
                    WARM_STORAGE_READ_GAS
                } else if cur_val.is_zero() {
                    SSTORE_SET_GAS
                } else {
                    SSTORE_RESET_GAS
                };
                charge!(base_cost.saturating_add(cold_extra));
                overlay.write_storage(frame.address, slot, new_val);
            }
            op::TLOAD => {
                charge!(100);
                let slot = SlotKey::from_u256(pop!());
                let val = overlay
                    .transient_storage
                    .get(&(frame.address, slot))
                    .copied()
                    .unwrap_or(U256::ZERO);
                push!(val);
            }
            op::TSTORE => {
                if frame.is_static {
                    fail_err!("transient storage write in static call");
                }
                charge!(100);
                let slot = SlotKey::from_u256(pop!());
                let val = pop!();
                overlay.write_transient(frame.address, slot, val);
            }
            op::JUMP => {
                charge!(8);
                let dest = pop!();
                if !dest.fits_usize() || !jumpdests.get(dest.as_usize()).copied().unwrap_or(false) {
                    fail_err!("invalid jump destination");
                }
                pc = dest.as_usize();
            }
            op::JUMPI => {
                charge!(10);
                let dest = pop!();
                let cond = pop!();
                if !cond.is_zero() {
                    if !dest.fits_usize()
                        || !jumpdests.get(dest.as_usize()).copied().unwrap_or(false)
                    {
                        fail_err!("invalid jumpi destination");
                    }
                    pc = dest.as_usize();
                }
            }
            op::PC => {
                charge!(2);
                push!(U256::from_u64(cur_pc as u64));
            }
            op::MSIZE => {
                charge!(2);
                push!(U256::from_u64(memory.len() as u64));
            }
            op::GAS => {
                charge!(2);
                push!(U256::from_u64(frame.gas_limit.saturating_sub(gas_used)));
            }
            op::JUMPDEST => {
                charge!(1);
            }
            op::PUSH0 => {
                charge!(2);
                push!(U256::ZERO);
            }
            op::PUSH1..=op::PUSH32 => {
                charge!(3);
                let n = (opcode - op::PUSH1 + 1) as usize;
                let mut buf = [0u8; 32];
                for i in 0..n {
                    buf[32 - n + i] = frame.code.get(pc + i).copied().unwrap_or(0);
                }
                pc = pc.saturating_add(n);
                push!(U256::from_be_bytes(buf));
            }
            op::DUP1..=op::DUP16 => {
                charge!(3);
                let n = (opcode - op::DUP1 + 1) as usize;
                if stack.len() < n {
                    fail_err!("stack underflow on DUP");
                }
                let v = stack[stack.len() - n];
                push!(v);
            }
            op::SWAP1..=op::SWAP16 => {
                charge!(3);
                let n = (opcode - op::SWAP1 + 1) as usize;
                let len = stack.len();
                if len <= n {
                    fail_err!("stack underflow on SWAP");
                }
                stack.swap(len - 1, len - 1 - n);
            }
            op::LOG0..=op::LOG4 => {
                if frame.is_static {
                    fail_err!("log emitted in static call");
                }
                let topic_count = (opcode - op::LOG0) as usize;
                let offset = pop!();
                let size = pop!();
                let mut topics = Vec::with_capacity(topic_count);
                for _ in 0..topic_count {
                    topics.push(Hash256(pop!().to_be_bytes()));
                }
                if !offset.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (off, len) = (offset.as_usize(), size.as_usize());
                charge!(
                    375u64
                        .saturating_add(375u64.saturating_mul(topic_count as u64))
                        .saturating_add(8u64.saturating_mul(len as u64))
                );
                mem_expand!(off, len);
                overlay.logs.push(Log {
                    address: frame.address,
                    topics,
                    data: mem_slice(&memory, off, len).to_vec(),
                });
            }
            op::CALL | op::DELEGATECALL | op::STATICCALL => {
                let req_gas = pop!();
                let target = Address::from_u256(pop!());
                let call_value = if opcode == op::CALL {
                    pop!()
                } else {
                    U256::ZERO
                };
                let args_off = pop!();
                let args_size = pop!();
                let ret_off = pop!();
                let ret_size = pop!();

                if opcode == op::CALL && frame.is_static && !call_value.is_zero() {
                    fail_err!("value transfer in static call");
                }
                if !args_off.fits_usize()
                    || !args_size.fits_usize()
                    || !ret_off.fits_usize()
                    || !ret_size.fits_usize()
                {
                    fail_oog!();
                }
                let (ao, al, ro, rl) = (
                    args_off.as_usize(),
                    args_size.as_usize(),
                    ret_off.as_usize(),
                    ret_size.as_usize(),
                );
                let access_cost = overlay.warm_account_cost(target);
                charge!(access_cost);
                mem_expand!(ao, al);
                mem_expand!(ro, rl);

                let remaining = frame.gas_limit.saturating_sub(gas_used);
                // EIP-150 63/64 rule
                let max_forward = remaining - remaining / 64;
                let sub_gas = if req_gas.fits_u64() {
                    req_gas.as_u64().min(max_forward)
                } else {
                    max_forward
                };

                if frame.depth >= MAX_CALL_DEPTH {
                    last_returndata.clear();
                    push!(U256::ZERO);
                    continue;
                }

                let sub_args = mem_slice(&memory, ao, al).to_vec();
                let snap = overlay.snapshot();

                if opcode == op::CALL && !call_value.is_zero() {
                    let cur_bal = overlay.read_balance(frame.address);
                    if cur_bal < call_value {
                        last_returndata.clear();
                        push!(U256::ZERO);
                        continue;
                    }
                    overlay.write_balance(frame.address, cur_bal - call_value);
                    let tb = overlay.read_balance(target);
                    overlay.write_balance(target, tb.saturating_add(call_value));
                }

                let target_code = overlay.read_code(target);
                let sub_res = if target_code.is_empty() {
                    FrameResult {
                        success: true,
                        gas_used: 0,
                        return_data: Vec::new(),
                        revert_reason: None,
                    }
                } else {
                    run_frame(
                        CallFrame {
                            address: if opcode == op::DELEGATECALL {
                                frame.address
                            } else {
                                target
                            },
                            caller: if opcode == op::DELEGATECALL {
                                frame.caller
                            } else {
                                frame.address
                            },
                            origin: frame.origin,
                            value: if opcode == op::DELEGATECALL {
                                frame.value
                            } else {
                                call_value
                            },
                            calldata: &sub_args,
                            code: target_code,
                            gas_limit: sub_gas,
                            is_static: frame.is_static || opcode == op::STATICCALL,
                            depth: frame.depth + 1,
                        },
                        env,
                        gas_price,
                        overlay,
                    )
                };

                charge!(sub_res.gas_used);
                if !sub_res.success {
                    overlay.revert_to(snap);
                }
                let copy_len = rl.min(sub_res.return_data.len());
                if copy_len > 0 {
                    memory[ro..ro + copy_len].copy_from_slice(&sub_res.return_data[..copy_len]);
                }
                last_returndata = sub_res.return_data;
                push!(U256::from_u64(u64::from(sub_res.success)));
            }
            op::RETURN => {
                let offset = pop!();
                let size = pop!();
                if !offset.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (off, len) = (offset.as_usize(), size.as_usize());
                mem_expand!(off, len);
                return FrameResult {
                    success: true,
                    gas_used,
                    return_data: mem_slice(&memory, off, len).to_vec(),
                    revert_reason: None,
                };
            }
            op::REVERT => {
                let offset = pop!();
                let size = pop!();
                if !offset.fits_usize() || !size.fits_usize() {
                    fail_oog!();
                }
                let (off, len) = (offset.as_usize(), size.as_usize());
                mem_expand!(off, len);
                return FrameResult {
                    success: false,
                    gas_used,
                    return_data: mem_slice(&memory, off, len).to_vec(),
                    revert_reason: Some("execution reverted".to_string()),
                };
            }
            op::INVALID => {
                fail_err!("invalid opcode (0xfe)");
            }
            other => {
                fail_err!(format!("unknown opcode 0x{:02x}", other));
            }
        }
    }

    FrameResult {
        success: true,
        gas_used,
        return_data: Vec::new(),
        revert_reason: None,
    }
}

/// Apply a single transaction's write trace directly to a mutable `WorldState`.
pub fn apply_trace(state: &mut WorldState, trace: &TxAccessTrace) {
    for (&addr, &bal) in &trace.balance_writes {
        state.set_balance(addr, bal);
    }
    for (&addr, &nonce) in &trace.nonce_writes {
        state.set_nonce(addr, nonce);
    }
    for (addr, code) in &trace.code_writes {
        state.set_code(*addr, code.clone());
    }
    for (&(addr, slot), &val) in &trace.storage_writes {
        state.set_storage(addr, slot, val);
    }
}

/// Helper: wrap runtime bytecode into minimal EVM initcode (`CODECOPY` + `RETURN`)
/// so `CREATE` deploys `runtime_code` cleanly under standard Ethereum semantics.
pub fn wrap_initcode(runtime_code: &[u8]) -> Vec<u8> {
    assert!(runtime_code.len() <= 0xffff);
    let len = runtime_code.len() as u16;
    // Initcode header (12 bytes):
    //   PUSH2 len (3) | DUP1 (1) | PUSH1 12 (2) | PUSH0 (1) | CODECOPY (1) | PUSH0 (1) | RETURN (1) -> 10 bytes!
    let header_len: u8 = 10;
    let mut init = Vec::with_capacity(header_len as usize + runtime_code.len());
    init.push(op::PUSH1 + 1); // PUSH2
    init.extend_from_slice(&len.to_be_bytes());
    init.push(op::DUP1);
    init.push(op::PUSH1);
    init.push(header_len);
    init.push(op::PUSH0);
    init.push(op::CODECOPY);
    init.push(op::PUSH0);
    init.push(op::RETURN);
    debug_assert_eq!(init.len(), header_len as usize);
    init.extend_from_slice(runtime_code);
    init
}
