//! Hardened JSON API backing the interactive `parallel-rattle-evm` web UI.

use std::process::Command;
use std::time::Instant;

use crate::accesses::latest_preceding_entry;
use crate::bal::{IndexedChange, SlotChanges};
use crate::encoding::{decode_bal_rlp, encode_bal_rlp};
use crate::evm::{create_address, op, wrap_initcode};
use crate::json::parse_json;
use crate::system_calls::{
    SystemCallContext, Withdrawal, BEACON_ROOTS_ADDRESS, HISTORY_STORAGE_ADDRESS,
};
use crate::together::{
    encode_u256_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, summarize_bal, BlockExecutionError, ParallelValidationError,
};
use crate::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};
use crate::u256::U256;

/// Minimal JSON string escaping.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn token_ledger_bytecode() -> Vec<u8> {
    let mut code = Vec::new();
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH0, op::CALLDATALOAD, op::SLOAD,
        op::LT,
    ]);
    let jump_dest_patch = code.len() + 1;
    code.extend([op::PUSH1, 0, op::JUMPI]);
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH0, op::CALLDATALOAD, op::SLOAD,
        op::SUB,
        op::PUSH0, op::CALLDATALOAD,
        op::SSTORE,
    ]);
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH1, 32, op::CALLDATALOAD, op::SLOAD,
        op::ADD,
        op::PUSH1, 32, op::CALLDATALOAD,
        op::SSTORE,
    ]);
    code.extend([
        op::PUSH1, 1,
        op::PUSH0, op::SLOAD,
        op::ADD,
        op::DUP1,
        op::PUSH0,
        op::SSTORE,
        op::PUSH0,
        op::MSTORE,
        op::PUSH1, 32,
        op::PUSH0,
        op::RETURN,
    ]);
    let revert_pc = code.len() as u8;
    code[jump_dest_patch] = revert_pc;
    code.extend([op::JUMPDEST, op::PUSH0, op::PUSH0, op::REVERT]);
    code
}

pub fn compute_heavy_contract(rounds: u64) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend([
        op::PUSH1, 32, op::CALLDATALOAD,
        op::PUSH0, op::CALLDATALOAD, op::SLOAD,
        op::ADD,
        op::PUSH8,
    ]);
    code.extend(rounds.to_be_bytes());

    let loop_pc = code.len() as u8;
    code.push(op::JUMPDEST);
    code.extend([op::DUP1, op::ISZERO]);
    let exit_patch = code.len() + 1;
    code.extend([op::PUSH1, 0, op::JUMPI]);

    code.extend([
        op::PUSH1, 1, op::SWAP1, op::SUB,
        op::SWAP1,
        op::PUSH1, 31, op::MUL,
        op::DUP2, op::ADD,
        op::SWAP1,
        op::PUSH1, loop_pc, op::JUMP,
    ]);

    let exit_pc = code.len() as u8;
    code[exit_patch] = exit_pc;
    code.extend([
        op::JUMPDEST,
        op::POP,
        op::DUP1,
        op::PUSH0, op::CALLDATALOAD,
        op::SSTORE,
        op::PUSH0, op::MSTORE,
        op::PUSH1, 32, op::PUSH0, op::RETURN,
    ]);
    code
}

fn token_calldata(from_slot: u64, to_slot: u64, amount: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(96);
    data.extend(encode_u256_arg(from_slot));
    data.extend(encode_u256_arg(to_slot));
    data.extend(encode_u256_arg(amount));
    data
}

fn compute_calldata(slot: u64, delta: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(64);
    data.extend(encode_u256_arg(slot));
    data.extend(encode_u256_arg(delta));
    data
}

fn addr_label(addr: Address, deployed: Option<Address>) -> String {
    if Some(addr) == deployed {
        return format!("DeployedCounter ({:?})", addr);
    }
    match addr {
        a if a == BEACON_ROOTS_ADDRESS => "EIP-4788 BeaconRoots (0xac02)".to_string(),
        a if a == HISTORY_STORAGE_ADDRESS => "EIP-2935 BlockHistory (0x2935)".to_string(),
        a if a == Address::from_u64(0xA001) => "Validator #99 (0xa001)".to_string(),
        a if a == Address::from_u64(1) => "Alice (0x0001)".to_string(),
        a if a == Address::from_u64(2) => "Bob (0x0002)".to_string(),
        a if a == Address::from_u64(3) => "Carol (0x0003)".to_string(),
        a if a == Address::from_u64(4) => "Dave (0x0004)".to_string(),
        a if a == Address::from_u64(0x1000) => "TokenLedger (0x1000)".to_string(),
        a if a == Address::from_u64(0xFEE) => "Coinbase (0x0fee)".to_string(),
        a => format!("{:?}", a),
    }
}

fn slot_num(slot: SlotKey) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&slot.0[24..32]);
    u64::from_be_bytes(b)
}

/// Strictly parse & run an interactive EIP-7928 block scenario with optional adversarial BAL tampering.
/// Returns `Err((status, json_body))` on malformed JSON or unknown parameters.
pub fn handle_run_block(body: &str) -> Result<String, (&'static str, String)> {
    let parsed = if body.trim().is_empty() {
        crate::json::JsonValue::Object(Default::default())
    } else {
        parse_json(body).map_err(|e| {
            (
                "400 Bad Request",
                format!("{{\"error\":{}}}", json_escape(&format!("invalid JSON: {:?}", e))),
            )
        })?
    };
    let obj = parsed.as_object().ok_or_else(|| {
        (
            "400 Bad Request",
            r#"{"error":"request body must be a JSON object"}"#.to_string(),
        )
    })?;

    let scenario = match obj.get("scenario") {
        None => "lifecycle".to_string(),
        Some(v) => match v.as_str() {
            Some(s @ ("lifecycle" | "defi" | "deploy")) => s.to_string(),
            _ => {
                return Err((
                    "400 Bad Request",
                    r#"{"error":"scenario must be one of: lifecycle, defi, deploy"}"#.to_string(),
                ));
            }
        },
    };

    let attack = match obj.get("attack") {
        None => "none".to_string(),
        Some(v) => match v.as_str() {
            Some(
                a @ ("none"
                | "header_hash"
                | "forged_storage"
                | "forged_withdrawal"
                | "phantom_write"
                | "unsorted_accounts"
                | "drop_account"),
            ) => a.to_string(),
            _ => {
                return Err((
                    "400 Bad Request",
                    r#"{"error":"unknown attack option"}"#.to_string(),
                ));
            }
        },
    };

    let threads = match obj.get("threads") {
        None => 4usize,
        Some(v) => v
            .as_u64()
            .ok_or((
                "400 Bad Request",
                r#"{"error":"threads must be an integer"}"#.to_string(),
            ))?
            .clamp(1, 16) as usize,
    };

    let query_tx = match obj.get("query_tx") {
        None => 5u64,
        Some(v) => v.as_u64().ok_or((
            "400 Bad Request",
            r#"{"error":"query_tx must be an integer"}"#.to_string(),
        ))?,
    };

    let is_lifecycle = scenario == "lifecycle";
    let env = BlockEnv::new(22_000_000, Address::from_u64(0xFEE), 10u64);

    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let carol = Address::from_u64(3);
    let dave = Address::from_u64(4);
    let token = Address::from_u64(0x1000);

    let mut initial_state = WorldState::new();
    let tx_descriptions: Vec<String>;
    let mut deployed_addr: Option<Address> = None;

    let txs = if scenario == "deploy" {
        for addr in [alice, bob, carol] {
            initial_state.set_balance(addr, 10_000_000_000u64);
        }
        let counter_runtime = vec![
            op::PUSH0, op::CALLDATALOAD,
            op::PUSH0, op::SLOAD,
            op::ADD,
            op::DUP1,
            op::PUSH0, op::SSTORE,
            op::PUSH0, op::MSTORE,
            op::PUSH1, 32, op::PUSH0, op::RETURN,
        ];
        let counter_init = wrap_initcode(&counter_runtime);
        let deployed = create_address(alice, 0);
        deployed_addr = Some(deployed);
        tx_descriptions = vec![
            "Alice deploys Counter bytecode contract (CREATE initcode)".to_string(),
            "Bob calls newly deployed Counter(+15) — code dependency on tx #1".to_string(),
            "Carol calls Counter(+27) — RAW storage dependency on tx #2".to_string(),
            "Alice calls Counter(+58) — RAW storage dependency on tx #3".to_string(),
            "Bob sends 100,000 wei ETH to Carol".to_string(),
        ];
        vec![
            Transaction {
                sender: alice,
                to: None,
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 200_000,
                gas_price: U256::from_u64(20),
                data: counter_init,
            },
            Transaction {
                sender: bob,
                to: Some(deployed),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: encode_u256_arg(15u64).to_vec(),
            },
            Transaction {
                sender: carol,
                to: Some(deployed),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: encode_u256_arg(27u64).to_vec(),
            },
            Transaction {
                sender: alice,
                to: Some(deployed),
                value: U256::ZERO,
                nonce: 1,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: encode_u256_arg(58u64).to_vec(),
            },
            Transaction {
                sender: bob,
                to: Some(carol),
                value: U256::from_u64(100_000),
                nonce: 1,
                gas_limit: 30_000,
                gas_price: U256::from_u64(15),
                data: Vec::new(),
            },
        ]
    } else {
        for addr in [alice, bob, carol, dave] {
            initial_state.set_balance(addr, 10_000_000_000u64);
        }
        let mut token_acct = AccountState {
            balance: U256::ZERO,
            nonce: 1,
            code: token_ledger_bytecode(),
            storage: Default::default(),
        };
        token_acct.storage.insert(SlotKey::from_u64(1), U256::from_u64(1_000));
        token_acct.storage.insert(SlotKey::from_u64(2), U256::from_u64(500));
        token_acct.storage.insert(SlotKey::from_u64(3), U256::from_u64(200));
        initial_state.set_account(token, token_acct);

        tx_descriptions = vec![
            "Alice -> Bob 400 tokens (Alice=600, Bob=900)".to_string(),
            "Bob -> Carol 700 tokens (RAW dep on tx #1; Bob=200, Carol=900)".to_string(),
            "Carol -> Dave 850 tokens (RAW dep on tx #2; Carol=50, Dave=850)".to_string(),
            "Alice -> Dave 700 tokens (REVERTS: Alice only has 600 after tx #1)".to_string(),
            "Dave -> Alice 300 tokens (RAW dep on tx #3; Dave=550, Alice=900)".to_string(),
            "Alice -> Bob 700 tokens (RAW dep on tx #5; Alice=200, Bob=900)".to_string(),
            "Bob sends 50,000 wei ETH to Dave".to_string(),
            "Dave sends 25,000 wei ETH to Carol".to_string(),
        ];

        vec![
            Transaction {
                sender: alice,
                to: Some(token),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(1, 2, 400),
            },
            Transaction {
                sender: bob,
                to: Some(token),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(2, 3, 700),
            },
            Transaction {
                sender: carol,
                to: Some(token),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(3, 4, 850),
            },
            Transaction {
                sender: alice,
                to: Some(token),
                value: U256::ZERO,
                nonce: 1,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(1, 4, 700),
            },
            Transaction {
                sender: dave,
                to: Some(token),
                value: U256::ZERO,
                nonce: 0,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(4, 1, 300),
            },
            Transaction {
                sender: alice,
                to: Some(token),
                value: U256::ZERO,
                nonce: 2,
                gas_limit: 150_000,
                gas_price: U256::from_u64(20),
                data: token_calldata(1, 2, 700),
            },
            Transaction {
                sender: bob,
                to: Some(dave),
                value: U256::from_u64(50_000),
                nonce: 1,
                gas_limit: 30_000,
                gas_price: U256::from_u64(15),
                data: Vec::new(),
            },
            Transaction {
                sender: dave,
                to: Some(carol),
                value: U256::from_u64(25_000),
                nonce: 1,
                gas_limit: 30_000,
                gas_price: U256::from_u64(15),
                data: Vec::new(),
            },
        ]
    };

    let validator_addr = Address::from_u64(0xA001);
    let sys_ctx = SystemCallContext {
        block_number: env.number,
        timestamp: env.timestamp,
        parent_beacon_block_root: U256::from_u128(0xDEAD_BEEF_CAFE_BABEu128),
        parent_block_hash: U256::from_u128(0x1234_5678_9ABC_DEF0u128),
        withdrawals: vec![
            Withdrawal {
                index: 100,
                validator_index: 42,
                address: alice,
                amount_gwei: 32_000,
            },
            Withdrawal {
                index: 101,
                validator_index: 99,
                address: validator_addr,
                amount_gwei: 16_500,
            },
        ],
    };

    let t_seq = Instant::now();
    let seq = if is_lifecycle {
        execute_full_block_sequential(&initial_state, &env, &txs, &sys_ctx)
    } else {
        execute_block_sequential(&initial_state, &env, &txs)
    }
    .map_err(|e| internal_error(&format!("preset scenario failed: {}", format_block_error(&e))))?;
    let seq_us = t_seq.elapsed().as_micros();

    let rlp_roundtrip_ok = decode_bal_rlp(&encode_bal_rlp(&seq.bal))
        .map(|d| d == seq.bal)
        .unwrap_or(false);

    let mut bal_for_par = seq.bal.clone();
    let mut check_header_hash = false;
    let attack_applied = match attack.as_str() {
        "header_hash" => {
            check_header_hash = true;
            if let Some(acct) = bal_for_par
                .accounts
                .iter_mut()
                .find(|a| !a.storage_changes.is_empty())
            {
                acct.storage_changes[0].changes[0].value =
                    acct.storage_changes[0].changes[0].value + U256::ONE;
            }
            "Tampered BAL byte vs Keccak-256 header block_access_list_hash"
        }
        "forged_storage" => {
            if let Some(acct) = bal_for_par
                .accounts
                .iter_mut()
                .find(|a| !a.storage_changes.is_empty())
            {
                acct.storage_changes[0].changes[0].value =
                    acct.storage_changes[0].changes[0].value + U256::ONE;
            }
            "Forged +1 on first storage post-value in BAL"
        }
        "forged_withdrawal" => {
            if let Some(acct) = bal_for_par
                .accounts
                .iter_mut()
                .find(|a| a.address == validator_addr)
            {
                if let Some(c) = acct.balance_changes.last_mut() {
                    c.value = c.value + U256::ONE;
                }
            } else if let Some(acct) = bal_for_par
                .accounts
                .iter_mut()
                .find(|a| !a.balance_changes.is_empty())
            {
                acct.balance_changes[0].value = acct.balance_changes[0].value + U256::ONE;
            }
            "Forged +1 wei on post-execution withdrawal (block_access_index = n + 1)"
        }
        "phantom_write" => {
            if let Some(acct) = bal_for_par.accounts.first_mut() {
                acct.storage_changes.push(SlotChanges {
                    slot: SlotKey::from_u64(999),
                    changes: vec![IndexedChange::new(1, U256::from_u64(777777))],
                });
            }
            "Injected phantom storage write (slot 999, tx #1) into BAL"
        }
        "unsorted_accounts" => {
            bal_for_par.accounts.reverse();
            "Reversed BAL account list (violating EIP-7928 lexicographical ordering)"
        }
        "drop_account" => {
            bal_for_par.accounts.pop();
            "Deleted last account from BAL (causing undeclared read/write)"
        }
        _ => {
            check_header_hash = is_lifecycle;
            if is_lifecycle {
                "None (valid canonical EIP-7928 BAL + Keccak-256 header verified + 0..n+1 lifecycle)"
            } else {
                "None (valid canonical EIP-7928 BAL)"
            }
        }
    };

    let t_par = Instant::now();
    let par_res = if is_lifecycle {
        let expected_hash = if check_header_hash {
            Some(seq.bal_hash)
        } else {
            None
        };
        execute_full_block_parallel(
            &initial_state,
            &env,
            &txs,
            &sys_ctx,
            &bal_for_par,
            expected_hash,
            threads,
        )
    } else if check_header_hash {
        match crate::encoding::verify_bal_hash(&bal_for_par, seq.bal_hash) {
            Ok(_) => execute_block_parallel(&initial_state, &env, &txs, &bal_for_par, threads),
            Err(m) => Err(BlockExecutionError::Validation(
                ParallelValidationError::BalHashMismatch {
                    expected: m.expected,
                    computed: m.computed,
                },
            )),
        }
    } else {
        execute_block_parallel(&initial_state, &env, &txs, &bal_for_par, threads)
    };
    let par_us = t_par.elapsed().as_micros();

    let (par_ok, par_root, par_err, exact_match) = match &par_res {
        Ok(par) => {
            let root = par.state_root.short_hex();
            let matched = par.final_state == seq.final_state
                && par.receipts == seq.receipts
                && par.state_root == seq.state_root;
            (true, Some(root), None, matched)
        }
        Err(err) => (false, None, Some(format_block_error(err)), false),
    };

    let mut receipts_json = String::from("[");
    for (i, r) in seq.receipts.iter().enumerate() {
        if i > 0 {
            receipts_json.push(',');
        }
        let desc = tx_descriptions.get(i).map(|s| s.as_str()).unwrap_or("");
        let return_str = if r.return_data.len() == 32 {
            let mut b = [0u8; 32];
            b.copy_from_slice(&r.return_data);
            Some(U256::from_be_bytes(b).to_dec_string())
        } else {
            None
        };
        receipts_json.push_str(&format!(
            "{{\"tx_index\":{},\"success\":{},\"gas_used\":{},\"description\":{},\"revert_reason\":{},\"return_val\":{}}}",
            r.tx_index,
            r.success,
            r.gas_used,
            json_escape(desc),
            r.revert_reason
                .as_deref()
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string()),
            return_str
                .as_deref()
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string())
        ));
    }
    receipts_json.push(']');

    let mut bal_accounts_json = String::from("[");
    for (ai, acct) in seq.bal.accounts.iter().enumerate() {
        if ai > 0 {
            bal_accounts_json.push(',');
        }
        let mut slots_json = String::from("[");
        for (si, sc) in acct.storage_changes.iter().enumerate() {
            if si > 0 {
                slots_json.push(',');
            }
            let base_val = initial_state.storage(acct.address, sc.slot);
            let prec = latest_preceding_entry(&sc.changes, query_tx);
            let pre_val = prec.map_or(base_val, |c| c.value);
            let prec_idx = prec.map_or("null".to_string(), |c| c.index.to_string());

            let mut ch_json = String::from("[");
            for (ci, c) in sc.changes.iter().enumerate() {
                if ci > 0 {
                    ch_json.push(',');
                }
                ch_json.push_str(&format!(
                    "{{\"index\":{},\"value\":{}}}",
                    c.index,
                    json_escape(&c.value.to_dec_string())
                ));
            }
            ch_json.push(']');

            slots_json.push_str(&format!(
                "{{\"slot\":{},\"initial\":{},\"prestate_at_query\":{},\"preceding_tx\":{},\"changes\":{}}}",
                slot_num(sc.slot),
                json_escape(&base_val.to_dec_string()),
                json_escape(&pre_val.to_dec_string()),
                prec_idx,
                ch_json
            ));
        }
        slots_json.push(']');

        let mut bal_ch_json = String::from("[");
        for (ci, c) in acct.balance_changes.iter().enumerate() {
            if ci > 0 {
                bal_ch_json.push(',');
            }
            bal_ch_json.push_str(&format!(
                "{{\"index\":{},\"value\":{}}}",
                c.index,
                json_escape(&c.value.to_dec_string())
            ));
        }
        bal_ch_json.push(']');

        let mut nonce_ch_json = String::from("[");
        for (ci, c) in acct.nonce_changes.iter().enumerate() {
            if ci > 0 {
                nonce_ch_json.push(',');
            }
            nonce_ch_json.push_str(&format!("{{\"index\":{},\"value\":{}}}", c.index, c.value));
        }
        nonce_ch_json.push(']');

        bal_accounts_json.push_str(&format!(
            "{{\"label\":{},\"address\":{},\"storage_changes\":{},\"balance_changes\":{},\"nonce_changes\":{},\"code_writes\":{}}}",
            json_escape(&addr_label(acct.address, deployed_addr)),
            json_escape(&format!("{:?}", acct.address)),
            slots_json,
            bal_ch_json,
            nonce_ch_json,
            acct.code_changes.len()
        ));
    }
    bal_accounts_json.push(']');

    let stats = summarize_bal(&seq.bal);
    let seq_root = seq.state_root.short_hex();

    Ok(format!(
        "{{\"scenario\":{},\"lifecycle\":{},\"threads\":{},\"query_tx\":{},\"attack\":{},\"attack_description\":{},\"seq_root\":{},\"par_ok\":{},\"par_root\":{},\"par_error\":{},\"exact_match\":{},\"seq_us\":{},\"par_us\":{},\"bal_hash\":{},\"ssz_root\":{},\"receipts_root\":{},\"rlp_size\":{},\"ssz_size\":{},\"rlp_roundtrip_ok\":{},\"stats\":{{\"accounts\":{},\"modified_slots\":{},\"storage_writes\":{},\"balance_writes\":{},\"nonce_writes\":{},\"max_writes_per_slot\":{}}},\"receipts\":{},\"bal\":{}}}",
        json_escape(&scenario),
        is_lifecycle,
        threads,
        query_tx,
        json_escape(&attack),
        json_escape(attack_applied),
        json_escape(&seq_root),
        par_ok,
        par_root
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        par_err
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        exact_match,
        seq_us,
        par_us,
        json_escape(&seq.bal_hash.to_hex()),
        json_escape(&seq.ssz_root.to_hex()),
        json_escape(&seq.receipts_root.to_hex()),
        seq.rlp_size,
        seq.ssz_size,
        rlp_roundtrip_ok,
        stats.accounts,
        stats.storage_slots_modified,
        stats.total_storage_writes,
        stats.total_balance_writes,
        stats.total_nonce_writes,
        stats.max_writes_to_single_slot,
        receipts_json,
        bal_accounts_json
    ))
}

/// A `500` response for a failure that indicates an engine bug, not bad input.
fn internal_error(msg: &str) -> (&'static str, String) {
    (
        "500 Internal Server Error",
        format!("{{\"error\":{}}}", json_escape(msg)),
    )
}

fn format_block_error(err: &BlockExecutionError) -> String {
    match err {
        BlockExecutionError::InvalidTransaction(e) => format!("InvalidTransaction: {:?}", e),
        BlockExecutionError::WorkerPanicked { worker, message } => {
            format!("WorkerPanicked: {} panicked: {}", worker, message)
        }
        BlockExecutionError::Validation(v) => match v {
            ParallelValidationError::BalHashMismatch { expected, computed } => format!(
                "BalHashMismatch: header expected {}, computed {}",
                expected.short_hex(),
                computed.short_hex()
            ),
            ParallelValidationError::InvalidBalOrdering(e) => {
                format!("InvalidBalOrdering: {:?}", e)
            }
            ParallelValidationError::UndeclaredAccountRead { tx_index, address } => {
                format!("UndeclaredAccountRead at tx #{}: account {:?}", tx_index, address)
            }
            ParallelValidationError::UndeclaredStorageRead {
                tx_index,
                address,
                slot,
            } => format!(
                "UndeclaredStorageRead at tx #{}: account {:?}, {:?}",
                tx_index, address, slot
            ),
            ParallelValidationError::PhantomBalAccount { address } => {
                format!("PhantomBalAccount: untouched account {:?}", address)
            }
            ParallelValidationError::PhantomBalStorageRead { address, slot } => format!(
                "PhantomBalStorageRead: unread slot {:?} on {:?}",
                slot, address
            ),
            ParallelValidationError::MissingOrMismatchedWrite {
                tx_index,
                address,
                field,
                slot,
            } => format!(
                "MissingOrMismatchedWrite at tx #{}: field='{}', account {:?}, slot={:?}",
                tx_index, field, address, slot
            ),
            ParallelValidationError::PhantomBalWrite {
                tx_index,
                address,
                field,
                slot,
            } => format!(
                "PhantomBalWrite at tx #{}: field='{}', account {:?}, slot={:?}",
                tx_index, field, address, slot
            ),
        },
    }
}

/// Strictly parse & run the multi-thread throughput benchmark.
pub fn handle_benchmark(body: &str) -> Result<String, (&'static str, String)> {
    let parsed = if body.trim().is_empty() {
        crate::json::JsonValue::Object(Default::default())
    } else {
        parse_json(body).map_err(|e| {
            (
                "400 Bad Request",
                format!("{{\"error\":{}}}", json_escape(&format!("invalid JSON: {:?}", e))),
            )
        })?
    };
    let obj = parsed.as_object().ok_or_else(|| {
        (
            "400 Bad Request",
            r#"{"error":"request body must be a JSON object"}"#.to_string(),
        )
    })?;

    let tx_count = match obj.get("tx_count") {
        None => 200usize,
        Some(v) => v
            .as_u64()
            .ok_or((
                "400 Bad Request",
                r#"{"error":"tx_count must be an integer"}"#.to_string(),
            ))?
            .clamp(16, 400) as usize,
    };
    let slots = match obj.get("slots") {
        None => 16usize,
        Some(v) => v
            .as_u64()
            .ok_or((
                "400 Bad Request",
                r#"{"error":"slots must be an integer"}"#.to_string(),
            ))?
            .clamp(1, 64) as usize,
    };
    let rounds = match obj.get("rounds") {
        None => 2000u64,
        Some(v) => v
            .as_u64()
            .ok_or((
                "400 Bad Request",
                r#"{"error":"rounds must be an integer"}"#.to_string(),
            ))?
            .clamp(200, 4000),
    };

    let mut env = BlockEnv::new(22_000_001, Address::from_u64(0xFEE), 10u64);
    env.gas_limit = 300_000_000;

    let contract = Address::from_u64(0x2000);
    let mut state = WorldState::new();
    state.set_account(
        contract,
        AccountState {
            balance: U256::ZERO,
            nonce: 1,
            code: compute_heavy_contract(rounds),
            storage: Default::default(),
        },
    );

    let mut txs = Vec::with_capacity(tx_count);
    for i in 0..tx_count {
        let sender = Address::from_u64(0x10_000 + i as u64);
        state.set_balance(sender, 1_000_000_000_000u64);
        let slot = (i % slots) as u64;
        txs.push(Transaction {
            sender,
            to: Some(contract),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 500_000,
            gas_price: U256::from_u64(15),
            data: compute_calldata(slot, (i + 1) as u64),
        });
    }

    let t0 = Instant::now();
    let seq = execute_block_sequential(&state, &env, &txs)
        .map_err(|e| internal_error(&format!("benchmark failed: {}", format_block_error(&e))))?;
    let seq_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let seq_root = seq.state_root.short_hex();

    let mut runs_json = String::from("[");
    for (idx, threads) in [1usize, 2, 4, 8].iter().enumerate() {
        if idx > 0 {
            runs_json.push(',');
        }
        let t1 = Instant::now();
        let par = execute_block_parallel(&state, &env, &txs, &seq.bal, *threads)
            .map_err(|e| internal_error(&format!("benchmark failed: {}", format_block_error(&e))))?;
        let par_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let matched = par.final_state == seq.final_state
            && par.receipts == seq.receipts
            && par.state_root == seq.state_root;
        let root = par.state_root.short_hex();
        let speedup = if par_ms > 0.0001 { seq_ms / par_ms } else { 1.0 };
        runs_json.push_str(&format!(
            "{{\"threads\":{},\"ms\":{:.3},\"speedup\":{:.2},\"root\":{},\"match\":{}}}",
            threads,
            par_ms,
            speedup,
            json_escape(&root),
            matched
        ));
    }
    runs_json.push(']');

    Ok(format!(
        "{{\"tx_count\":{},\"slots\":{},\"rounds\":{},\"seq_ms\":{:.3},\"seq_root\":{},\"runs\":{}}}",
        tx_count,
        slots,
        rounds,
        seq_ms,
        json_escape(&seq_root),
        runs_json
    ))
}

/// Run the real AnTT proof checker (`./scripts/verify-proofs.sh`) live and return its kernel output.
pub fn handle_verify_proofs(repo_root: &str, antt_dir: &str) -> String {
    let script = format!("{}/scripts/verify-proofs.sh", repo_root);
    let t0 = Instant::now();
    let output = Command::new(&script).arg(antt_dir).output();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let combined = if stderr.trim().is_empty() {
                stdout
            } else {
                format!("{}\n{}", stdout, stderr)
            };
            format!(
                "{{\"ok\":{},\"exit_code\":{},\"elapsed_ms\":{:.1},\"output\":{}}}",
                out.status.success(),
                out.status.code().unwrap_or(-1),
                elapsed_ms,
                json_escape(&combined)
            )
        }
        Err(e) => format!(
            "{{\"ok\":false,\"exit_code\":-1,\"elapsed_ms\":{:.1},\"output\":{}}}",
            elapsed_ms,
            json_escape(&format!("Failed to run verify-proofs.sh: {}", e))
        ),
    }
}

/// Return source code for an allowlisted proof / Rattle / Rust file.
pub fn handle_source_file(repo_root: &str, name: &str) -> Option<String> {
    let rel = match name {
        "Accesses.antt" => "proofs/src/Accesses.antt",
        "BinarySearch.antt" => "proofs/src/BinarySearch.antt",
        "Plan.antt" => "proofs/src/Plan.antt",
        "Together.antt" => "proofs/src/Together.antt",
        "Lifecycle.antt" => "proofs/src/Lifecycle.antt",
        "Validation.antt" => "proofs/src/Validation.antt",
        "accesses.rt" => "rattle/src/accesses.rt",
        "plan.rt" => "rattle/src/plan.rt",
        "together.rt" => "rattle/src/together.rt",
        "main.rt" => "rattle/src/main.rt",
        "accesses.rs" => "src/accesses.rs",
        "plan.rs" => "src/plan.rs",
        "together.rs" => "src/together.rs",
        "encoding.rs" => "src/encoding.rs",
        "mpt.rs" => "src/mpt.rs",
        "system_calls.rs" => "src/system_calls.rs",
        _ => return None,
    };
    let full = format!("{}/{}", repo_root, rel);
    let content = std::fs::read_to_string(full).ok()?;
    Some(format!(
        "{{\"name\":{},\"path\":{},\"content\":{}}}",
        json_escape(name),
        json_escape(rel),
        json_escape(&content)
    ))
}
