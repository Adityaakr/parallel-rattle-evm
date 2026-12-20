//! Deterministic mini-EVM transaction executor with exact EIP-7928 access tracking.
//!
//! Supports ETH value transfers, gas accounting, contract deployment, and a compact
//! stack-based bytecode VM (`SLOAD`, `SSTORE`, arithmetic, comparisons, jumps,
//! calldata, `RETURN`, `REVERT`) so realistic multi-tx Ethereum blocks (transfers,
//! ERC-20 token ledgers, AMM swaps, contested storage) can be executed both
//! sequentially and in parallel against EIP-7928 reconstructed pre-states.

use std::collections::BTreeMap;

use crate::types::{
    Address, BlockAccessIndex, BlockEnv, SlotKey, Transaction, TxAccessTrace, TxExecutionOutcome,
    TxReceipt, Word, WorldState,
};

/// Minimal EVM opcode set.
pub mod op {
    pub const STOP: u8 = 0x00;
    pub const ADD: u8 = 0x01;
    pub const MUL: u8 = 0x02;
    pub const SUB: u8 = 0x03;
    pub const DIV: u8 = 0x04;
    pub const LT: u8 = 0x10;
    pub const GT: u8 = 0x11;
    pub const EQ: u8 = 0x14;
    pub const ISZERO: u8 = 0x15;
    pub const CALLER: u8 = 0x33;
    pub const CALLVALUE: u8 = 0x34;
    pub const CALLDATALOAD: u8 = 0x35;
    pub const POP: u8 = 0x50;
    pub const SLOAD: u8 = 0x54;
    pub const SSTORE: u8 = 0x55;
    pub const JUMP: u8 = 0x56;
    pub const JUMPI: u8 = 0x57;
    pub const JUMPDEST: u8 = 0x5b;
    pub const PUSH1: u8 = 0x60;
    pub const PUSH8: u8 = 0x67;
    pub const DUP1: u8 = 0x80;
    pub const DUP2: u8 = 0x81;
    pub const SWAP1: u8 = 0x90;
    pub const RETURN_TOP: u8 = 0xf3;
    pub const REVERT: u8 = 0xfd;
}

/// Abstract read-only state provider so the exact same EVM transition function runs
/// identically over both a mutable sequential `WorldState` and a parallel
/// `TxPreStateView`.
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

const INTRINSIC_GAS: u64 = 21_000;
const SLOAD_GAS: u64 = 2_100;
const SSTORE_GAS: u64 = 5_000;
const STEP_GAS: u64 = 3;

/// Deterministic contract creation address derived from `(sender, nonce)`.
pub fn create_address(sender: Address, nonce: u64) -> Address {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in &sender.0 {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    for &b in &nonce.to_be_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    Address::from_u64(h | 0x0001_0000_0000_0000)
}

/// Overlay that tracks reads and staged writes during a single transaction.
struct TxOverlay<'a, S: StateReader> {
    base: &'a S,
    trace: TxAccessTrace,
    staged_balances: BTreeMap<Address, Word>,
    staged_nonces: BTreeMap<Address, u64>,
    staged_code: BTreeMap<Address, Vec<u8>>,
    staged_storage: BTreeMap<(Address, SlotKey), Word>,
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
        }
    }

    fn read_balance(&mut self, addr: Address) -> Word {
        self.trace.accounts_read.insert(addr);
        if let Some(&v) = self.staged_balances.get(&addr) {
            v
        } else {
            self.base.balance(addr)
        }
    }

    fn read_nonce(&mut self, addr: Address) -> u64 {
        self.trace.accounts_read.insert(addr);
        if let Some(&v) = self.staged_nonces.get(&addr) {
            v
        } else {
            self.base.nonce(addr)
        }
    }

    fn read_code(&mut self, addr: Address) -> Vec<u8> {
        self.trace.accounts_read.insert(addr);
        if let Some(c) = self.staged_code.get(&addr) {
            c.clone()
        } else {
            self.base.code(addr).to_vec()
        }
    }

    fn read_storage(&mut self, addr: Address, slot: SlotKey) -> Word {
        self.trace.accounts_read.insert(addr);
        self.trace.storage_reads.insert((addr, slot));
        if let Some(&v) = self.staged_storage.get(&(addr, slot)) {
            v
        } else {
            self.base.storage(addr, slot)
        }
    }

    fn write_balance(&mut self, addr: Address, val: Word) {
        self.trace.accounts_read.insert(addr);
        self.staged_balances.insert(addr, val);
    }

    fn write_nonce(&mut self, addr: Address, val: u64) {
        self.trace.accounts_read.insert(addr);
        self.staged_nonces.insert(addr, val);
    }

    fn write_code(&mut self, addr: Address, code: Vec<u8>) {
        self.trace.accounts_read.insert(addr);
        self.staged_code.insert(addr, code);
    }

    fn write_storage(&mut self, addr: Address, slot: SlotKey, val: Word) {
        self.trace.accounts_read.insert(addr);
        self.trace.storage_reads.insert((addr, slot));
        self.staged_storage.insert((addr, slot), val);
    }

    /// Finalize staged writes into `trace.*_writes`, recording only genuine mutations
    /// relative to `base` (matching EIP-7928 post-tx state diff semantics).
    fn into_trace(mut self) -> TxAccessTrace {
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
        self.trace
    }
}

fn address_to_word(addr: Address) -> Word {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&addr.0[4..20]);
    u128::from_be_bytes(buf)
}

fn read_calldata_u64_word(data: &[u8], offset: usize) -> Word {
    let mut buf = [0u8; 8];
    for i in 0..8 {
        if offset + i < data.len() {
            buf[i] = data[offset + i];
        }
    }
    u64::from_be_bytes(buf) as Word
}

/// Execute a single Ethereum transaction deterministically against any `StateReader`.
pub fn execute_tx<S: StateReader>(
    state: &S,
    env: &BlockEnv,
    tx: &Transaction,
    tx_index: BlockAccessIndex,
) -> TxExecutionOutcome {
    let mut overlay = TxOverlay::new(state);

    let sender_nonce = overlay.read_nonce(tx.sender);
    let sender_balance = overlay.read_balance(tx.sender);

    if tx.nonce != sender_nonce {
        return TxExecutionOutcome {
            receipt: TxReceipt {
                tx_index,
                success: false,
                gas_used: 0,
                return_data: Vec::new(),
                revert_reason: Some(format!(
                    "nonce mismatch: expected {}, got {}",
                    sender_nonce, tx.nonce
                )),
            },
            trace: overlay.into_trace(),
        };
    }

    if tx.gas_limit < INTRINSIC_GAS {
        return TxExecutionOutcome {
            receipt: TxReceipt {
                tx_index,
                success: false,
                gas_used: 0,
                return_data: Vec::new(),
                revert_reason: Some("intrinsic gas exceeds gas_limit".to_string()),
            },
            trace: overlay.into_trace(),
        };
    }

    let effective_gas_price = tx.gas_price.max(env.base_fee);
    let max_fee = (tx.gas_limit as Word).saturating_mul(effective_gas_price);
    let upfront_cost = max_fee.saturating_add(tx.value);

    if sender_balance < upfront_cost {
        return TxExecutionOutcome {
            receipt: TxReceipt {
                tx_index,
                success: false,
                gas_used: 0,
                return_data: Vec::new(),
                revert_reason: Some("insufficient balance for gas + value".to_string()),
            },
            trace: overlay.into_trace(),
        };
    }

    // Deduct upfront gas & increment sender nonce.
    overlay.write_nonce(tx.sender, sender_nonce + 1);
    overlay.write_balance(tx.sender, sender_balance - max_fee);

    // Snapshot state after upfront fee + nonce so a REVERT rolls back value & storage
    // while keeping gas deduction and nonce increment.
    let pre_call_balances = overlay.staged_balances.clone();
    let pre_call_storage = overlay.staged_storage.clone();
    let pre_call_code = overlay.staged_code.clone();

    let mut gas_used = INTRINSIC_GAS;
    let mut success = true;
    let mut return_data = Vec::new();
    let mut revert_reason = None;

    match tx.to {
        None => {
            // Contract deployment: treat `tx.data` as runtime bytecode.
            let deployed = create_address(tx.sender, sender_nonce);
            let deploy_gas = (tx.data.len() as u64).saturating_mul(200);
            if gas_used + deploy_gas > tx.gas_limit {
                gas_used = tx.gas_limit;
                success = false;
                revert_reason = Some("out of gas during contract creation".to_string());
            } else {
                gas_used += deploy_gas;
                let sb = overlay.read_balance(tx.sender);
                overlay.write_balance(tx.sender, sb - tx.value);
                let db = overlay.read_balance(deployed);
                overlay.write_balance(deployed, db.saturating_add(tx.value));
                overlay.write_code(deployed, tx.data.clone());
                return_data = deployed.0.to_vec();
            }
        }
        Some(target) => {
            // Transfer value to target.
            let sb = overlay.read_balance(tx.sender);
            overlay.write_balance(tx.sender, sb - tx.value);
            let tb = overlay.read_balance(target);
            overlay.write_balance(target, tb.saturating_add(tx.value));

            let code = overlay.read_code(target);
            if !code.is_empty() {
                let vm_res = run_bytecode(
                    &code,
                    target,
                    tx,
                    &mut overlay,
                    tx.gas_limit - gas_used,
                );
                gas_used += vm_res.gas_used;
                success = vm_res.success;
                return_data = vm_res.return_data;
                revert_reason = vm_res.revert_reason;
            }
        }
    }

    if !success {
        // Roll back contract mutations on revert, preserving read accesses, nonce, and gas.
        overlay.staged_balances = pre_call_balances;
        overlay.staged_storage = pre_call_storage;
        overlay.staged_code = pre_call_code;
    }

    // Refund unused gas to sender and credit priority fee to coinbase.
    let unused_gas = tx.gas_limit.saturating_sub(gas_used);
    let refund = (unused_gas as Word).saturating_mul(effective_gas_price);
    let sender_post = overlay.read_balance(tx.sender);
    overlay.write_balance(tx.sender, sender_post.saturating_add(refund));

    let priority_fee = effective_gas_price.saturating_sub(env.base_fee);
    let coinbase_tip = (gas_used as Word).saturating_mul(priority_fee);
    if coinbase_tip > 0 {
        let cb = overlay.read_balance(env.coinbase);
        overlay.write_balance(env.coinbase, cb.saturating_add(coinbase_tip));
    }

    TxExecutionOutcome {
        receipt: TxReceipt {
            tx_index,
            success,
            gas_used,
            return_data,
            revert_reason,
        },
        trace: overlay.into_trace(),
    }
}

struct VmResult {
    success: bool,
    gas_used: u64,
    return_data: Vec<u8>,
    revert_reason: Option<String>,
}

fn run_bytecode<S: StateReader>(
    code: &[u8],
    contract: Address,
    tx: &Transaction,
    overlay: &mut TxOverlay<'_, S>,
    gas_budget: u64,
) -> VmResult {
    let mut stack: Vec<Word> = Vec::with_capacity(32);
    let mut pc: usize = 0;
    let mut gas_used: u64 = 0;

    macro_rules! charge {
        ($cost:expr) => {
            if gas_used.saturating_add($cost) > gas_budget {
                return VmResult {
                    success: false,
                    gas_used: gas_budget,
                    return_data: Vec::new(),
                    revert_reason: Some("out of gas".to_string()),
                };
            }
            gas_used += $cost;
        };
    }

    macro_rules! pop {
        () => {
            match stack.pop() {
                Some(v) => v,
                None => {
                    return VmResult {
                        success: false,
                        gas_used,
                        return_data: Vec::new(),
                        revert_reason: Some("stack underflow".to_string()),
                    }
                }
            }
        };
    }

    while pc < code.len() {
        let opcode = code[pc];
        pc += 1;

        match opcode {
            op::STOP => {
                return VmResult {
                    success: true,
                    gas_used,
                    return_data: Vec::new(),
                    revert_reason: None,
                };
            }
            op::ADD => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(a.wrapping_add(b));
            }
            op::SUB => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(a.wrapping_sub(b));
            }
            op::MUL => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(a.wrapping_mul(b));
            }
            op::DIV => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(if b == 0 { 0 } else { a / b });
            }
            op::LT => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(u128::from(a < b));
            }
            op::GT => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(u128::from(a > b));
            }
            op::EQ => {
                charge!(STEP_GAS);
                let a = pop!();
                let b = pop!();
                stack.push(u128::from(a == b));
            }
            op::ISZERO => {
                charge!(STEP_GAS);
                let a = pop!();
                stack.push(u128::from(a == 0));
            }
            op::CALLER => {
                charge!(STEP_GAS);
                stack.push(address_to_word(tx.sender));
            }
            op::CALLVALUE => {
                charge!(STEP_GAS);
                stack.push(tx.value);
            }
            op::CALLDATALOAD => {
                charge!(STEP_GAS);
                let offset = pop!() as usize;
                stack.push(read_calldata_u64_word(&tx.data, offset));
            }
            op::POP => {
                charge!(STEP_GAS);
                let _ = pop!();
            }
            op::SLOAD => {
                charge!(SLOAD_GAS);
                let slot_num = pop!() as u64;
                let val = overlay.read_storage(contract, SlotKey::from_u64(slot_num));
                stack.push(val);
            }
            op::SSTORE => {
                charge!(SSTORE_GAS);
                let slot_num = pop!() as u64;
                let val = pop!();
                overlay.write_storage(contract, SlotKey::from_u64(slot_num), val);
            }
            op::JUMP => {
                charge!(STEP_GAS);
                let dest = pop!() as usize;
                if code.get(dest) != Some(&op::JUMPDEST) {
                    return VmResult {
                        success: false,
                        gas_used,
                        return_data: Vec::new(),
                        revert_reason: Some(format!("invalid jump destination {}", dest)),
                    };
                }
                pc = dest;
            }
            op::JUMPI => {
                charge!(STEP_GAS);
                let dest = pop!() as usize;
                let cond = pop!();
                if cond != 0 {
                    if code.get(dest) != Some(&op::JUMPDEST) {
                        return VmResult {
                            success: false,
                            gas_used,
                            return_data: Vec::new(),
                            revert_reason: Some(format!("invalid jumpi destination {}", dest)),
                        };
                    }
                    pc = dest;
                }
            }
            op::JUMPDEST => {
                charge!(1);
            }
            op::PUSH1 => {
                charge!(STEP_GAS);
                let val = *code.get(pc).unwrap_or(&0) as Word;
                pc += 1;
                stack.push(val);
            }
            op::PUSH8 => {
                charge!(STEP_GAS);
                let mut buf = [0u8; 8];
                for i in 0..8 {
                    buf[i] = *code.get(pc + i).unwrap_or(&0);
                }
                pc += 8;
                stack.push(u64::from_be_bytes(buf) as Word);
            }
            op::DUP1 => {
                charge!(STEP_GAS);
                let v = match stack.last() {
                    Some(&v) => v,
                    None => {
                        return VmResult {
                            success: false,
                            gas_used,
                            return_data: Vec::new(),
                            revert_reason: Some("stack underflow on DUP1".to_string()),
                        }
                    }
                };
                stack.push(v);
            }
            op::DUP2 => {
                charge!(STEP_GAS);
                if stack.len() < 2 {
                    return VmResult {
                        success: false,
                        gas_used,
                        return_data: Vec::new(),
                        revert_reason: Some("stack underflow on DUP2".to_string()),
                    };
                }
                let v = stack[stack.len() - 2];
                stack.push(v);
            }
            op::SWAP1 => {
                charge!(STEP_GAS);
                let len = stack.len();
                if len < 2 {
                    return VmResult {
                        success: false,
                        gas_used,
                        return_data: Vec::new(),
                        revert_reason: Some("stack underflow on SWAP1".to_string()),
                    };
                }
                stack.swap(len - 1, len - 2);
            }
            op::RETURN_TOP => {
                charge!(STEP_GAS);
                let val = pop!();
                return VmResult {
                    success: true,
                    gas_used,
                    return_data: val.to_be_bytes().to_vec(),
                    revert_reason: None,
                };
            }
            op::REVERT => {
                charge!(STEP_GAS);
                return VmResult {
                    success: false,
                    gas_used,
                    return_data: Vec::new(),
                    revert_reason: Some("execution reverted".to_string()),
                };
            }
            other => {
                return VmResult {
                    success: false,
                    gas_used,
                    return_data: Vec::new(),
                    revert_reason: Some(format!("unknown opcode 0x{:02x}", other)),
                };
            }
        }
    }

    VmResult {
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
