use std::time::Instant;

use parallel_rattle_evm::accesses::{latest_preceding_entry, latest_preceding_spec};
use parallel_rattle_evm::bal::IndexedChange;
use parallel_rattle_evm::encoding::decode_bal_rlp;
use parallel_rattle_evm::evm::op;
use parallel_rattle_evm::system_calls::{
    SystemCallContext, Withdrawal, BEACON_ROOTS_ADDRESS, HISTORY_BUFFER_LENGTH,
};
use parallel_rattle_evm::together::{
    encode_u64_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, summarize_bal, ParallelValidationError,
};
use parallel_rattle_evm::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};

/// Compile a real mini-EVM Token Ledger contract:
/// - Storage slot 0: total successful transfer count
/// - Storage slot `k` (k >= 1): token balance of account `k`
/// - Calldata (24 bytes): `[from_slot: u64 | to_slot: u64 | amount: u64]`
/// - Behavior:
///   1. Loads `bal_from = SLOAD(from_slot)`
///   2. If `bal_from < amount`, executes `REVERT`
///   3. Writes `SSTORE(from_slot, bal_from - amount)`
///   4. Loads `bal_to = SLOAD(to_slot)` and writes `SSTORE(to_slot, bal_to + amount)`
///   5. Increments global transfer counter `SSTORE(0, SLOAD(0) + 1)`
///   6. Returns new transfer counter via `RETURN_TOP`
fn token_ledger_bytecode() -> Vec<u8> {
    let mut code = Vec::new();

    // Load amount = calldata[16], bal_from = SLOAD(calldata[0])
    code.extend([
        op::PUSH1, 16, op::CALLDATALOAD, // stack: [amount]
        op::PUSH1, 0, op::CALLDATALOAD, op::SLOAD, // stack: [amount, bal_from]
        op::LT, // stack: [bal_from < amount]  (remember LT pops a=top=bal_from, b=amount -> a < b)
    ]);

    // Placeholder for revert jump target:
    let jump_dest_patch = code.len() + 1;
    code.extend([op::PUSH1, 0, op::JUMPI]); // if bal_from < amount -> jump to revert

    // SSTORE(from_slot, bal_from - amount)
    // Remember SSTORE pops slot=top, val=second; SUB pops a=top, b=second -> a - b
    code.extend([
        op::PUSH1, 16, op::CALLDATALOAD, // [amount]
        op::PUSH1, 0, op::CALLDATALOAD, op::SLOAD, // [amount, bal_from]
        op::SUB, // [bal_from - amount]
        op::PUSH1, 0, op::CALLDATALOAD, // [bal_from - amount, from_slot]
        op::SSTORE,
    ]);

    // SSTORE(to_slot, SLOAD(to_slot) + amount)
    code.extend([
        op::PUSH1, 16, op::CALLDATALOAD, // [amount]
        op::PUSH1, 8, op::CALLDATALOAD, op::SLOAD, // [amount, bal_to]
        op::ADD, // [bal_to + amount]
        op::PUSH1, 8, op::CALLDATALOAD, // [bal_to + amount, to_slot]
        op::SSTORE,
    ]);

    // Increment transfer counter at slot 0 and return it
    code.extend([
        op::PUSH1, 1, // [1]
        op::PUSH1, 0, op::SLOAD, // [1, count]
        op::ADD, // [count + 1]
        op::DUP1, // [count + 1, count + 1]
        op::PUSH1, 0, // [count + 1, count + 1, 0]
        op::SSTORE, // [count + 1]
        op::RETURN_TOP,
    ]);

    // Revert label
    let revert_pc = code.len() as u8;
    code[jump_dest_patch] = revert_pc;
    code.extend([op::JUMPDEST, op::REVERT]);

    code
}

/// Compile a compute-heavy contract that hashes/iterates `rounds` times before
/// updating storage slot `target_slot`, useful for demonstrating real multi-core
/// speedup under parallel EIP-7928 execution.
fn compute_heavy_contract(rounds: u64) -> Vec<u8> {
    let mut code = Vec::new();
    // Slot 0 = calldata[0], accumulator starts at SLOAD(slot) + calldata[8]
    code.extend([
        op::PUSH1, 8, op::CALLDATALOAD, // [delta]
        op::PUSH1, 0, op::CALLDATALOAD, op::SLOAD, // [delta, cur]
        op::ADD, // [acc]
        op::PUSH8,
    ]);
    code.extend(rounds.to_be_bytes()); // [acc, counter]

    let loop_pc = code.len() as u8;
    code.push(op::JUMPDEST); // loop start: [acc, counter]
    code.extend([
        op::DUP1, // [acc, counter, counter]
        op::ISZERO, // [acc, counter, counter == 0]
    ]);
    let exit_patch = code.len() + 1;
    code.extend([op::PUSH1, 0, op::JUMPI]);

    // acc = acc * 31 + counter; counter = counter - 1
    code.extend([
        op::PUSH1, 1, op::SWAP1, op::SUB, // [acc, counter - 1]
        op::SWAP1, // [counter - 1, acc]
        op::PUSH1, 31, op::MUL, // [counter - 1, acc * 31]
        op::DUP2, op::ADD, // [counter - 1, acc * 31 + (counter - 1)]
        op::SWAP1, // [new_acc, counter - 1]
        op::PUSH1, loop_pc, op::JUMP,
    ]);

    let exit_pc = code.len() as u8;
    code[exit_patch] = exit_pc;
    code.extend([
        op::JUMPDEST,
        op::POP, // [acc]
        op::DUP1,
        op::PUSH1, 0, op::CALLDATALOAD, // [acc, acc, slot]
        op::SSTORE,
        op::RETURN_TOP,
    ]);

    code
}

fn token_calldata(from_slot: u64, to_slot: u64, amount: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(24);
    data.extend(encode_u64_arg(from_slot as u128));
    data.extend(encode_u64_arg(to_slot as u128));
    data.extend(encode_u64_arg(amount as u128));
    data
}

fn compute_calldata(slot: u64, delta: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(16);
    data.extend(encode_u64_arg(slot as u128));
    data.extend(encode_u64_arg(delta as u128));
    data
}

fn main() {
    println!("==================================================================");
    println!("  parallel-rattle-evm — EIP-7928 Parallel Ethereum Execution Demo");
    println!("  Modules: accesses.rs | plan.rs | together.rs  (+ AnTT proofs)");
    println!("==================================================================\n");

    // ------------------------------------------------------------------
    // 1. Accesses.rs preceding-lookup sanity check
    // ------------------------------------------------------------------
    let sample_changes = vec![
        IndexedChange::new(1, 100u128),
        IndexedChange::new(4, 250u128),
        IndexedChange::new(9, 999u128),
    ];
    for q in 0..=11 {
        let fast = latest_preceding_entry(&sample_changes, q);
        let spec = latest_preceding_spec(&sample_changes, q);
        assert_eq!(fast, spec, "binary search diverged from spec at query {q}");
    }
    println!("[1/3] accesses.rs binary-search lookup matches linear spec for all queries 0..=11.");

    // ------------------------------------------------------------------
    // 2. Contested EIP-7928 block (RAW/WAR/WAW dependencies + REVERT)
    // ------------------------------------------------------------------
    let env = BlockEnv {
        number: 22_000_000,
        coinbase: Address::from_u64(0xFEE),
        base_fee: 10,
    };

    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let carol = Address::from_u64(3);
    let dave = Address::from_u64(4);
    let token = Address::from_u64(0x1000);

    let mut initial_state = WorldState::new();
    for addr in [alice, bob, carol, dave] {
        initial_state.set_balance(addr, 10_000_000_000);
    }
    let mut token_acct = AccountState {
        balance: 0,
        nonce: 1,
        code: token_ledger_bytecode(),
        storage: Default::default(),
    };
    token_acct.storage.insert(SlotKey::from_u64(1), 1_000); // Alice starts with 1000 tokens
    token_acct.storage.insert(SlotKey::from_u64(2), 500); // Bob starts with 500 tokens
    token_acct.storage.insert(SlotKey::from_u64(3), 200); // Carol starts with 200 tokens
    initial_state.set_account(token, token_acct);

    // Block with overlapping storage slots & accounts:
    // tx1: Alice -> Bob 400 tokens (Alice=600, Bob=900, count=1)
    // tx2: Bob -> Carol 700 tokens (depends on tx1! Bob=200, Carol=900, count=2)
    // tx3: Carol -> Dave 850 tokens (depends on tx2! Carol=50, Dave=850, count=3)
    // tx4: Alice -> Dave 700 tokens (REVERTS! Alice only has 600 after tx1)
    // tx5: Dave -> Alice 300 tokens (depends on tx3! Dave=550, Alice=900, count=4)
    // tx6: Alice -> Bob 700 tokens (depends on tx5! Alice=200, Bob=900, count=5)
    // tx7: Bob sends 50,000 wei ETH directly to Dave
    // tx8: Dave sends 25,000 wei ETH directly to Carol
    let txs = vec![
        Transaction {
            sender: alice,
            to: Some(token),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(1, 2, 400),
        },
        Transaction {
            sender: bob,
            to: Some(token),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(2, 3, 700),
        },
        Transaction {
            sender: carol,
            to: Some(token),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(3, 4, 850),
        },
        Transaction {
            sender: alice,
            to: Some(token),
            value: 0,
            nonce: 1,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(1, 4, 700), // reverts!
        },
        Transaction {
            sender: dave,
            to: Some(token),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(4, 1, 300),
        },
        Transaction {
            sender: alice,
            to: Some(token),
            value: 0,
            nonce: 2,
            gas_limit: 100_000,
            gas_price: 20,
            data: token_calldata(1, 2, 700),
        },
        Transaction {
            sender: bob,
            to: Some(dave),
            value: 50_000,
            nonce: 1,
            gas_limit: 30_000,
            gas_price: 15,
            data: Vec::new(),
        },
        Transaction {
            sender: dave,
            to: Some(carol),
            value: 25_000,
            nonce: 1,
            gas_limit: 30_000,
            gas_price: 15,
            data: Vec::new(),
        },
    ];

    let validator_addr = Address::from_u64(0xA001);
    let sys_ctx = SystemCallContext {
        block_number: env.number,
        timestamp: 1_766_000_012,
        parent_beacon_block_root: 0xDEAD_BEEF_CAFE_BABEu128,
        parent_block_hash: 0x1234_5678_9ABC_DEF0u128,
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

    let seq = execute_full_block_sequential(&initial_state, &env, &txs, &sys_ctx);
    let par = execute_full_block_parallel(
        &initial_state,
        &env,
        &txs,
        &sys_ctx,
        &seq.bal,
        Some(seq.bal_hash),
        4,
    )
    .expect("valid EIP-7928 BAL must pass parallel validation");

    assert_eq!(seq.receipts, par.receipts);
    assert_eq!(seq.final_state, par.final_state);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);

    // Verify canonical RLP round-trip
    let decoded = decode_bal_rlp(&parallel_rattle_evm::encoding::encode_bal_rlp(&seq.bal))
        .expect("canonical EIP-7928 RLP round-trip must succeed");
    assert_eq!(decoded, seq.bal);

    let stats = summarize_bal(&seq.bal);
    let beacon_root_slot =
        SlotKey::from_u64((sys_ctx.timestamp % HISTORY_BUFFER_LENGTH) + HISTORY_BUFFER_LENGTH);
    println!("\n[2/3] Full 3-Phase EIP-7928 Block (Index 0 SysCalls + 8 Contested Txs + Index 9 Withdrawals):");
    println!(
        "  BAL summary     : {} accounts, {} modified slots, {} storage writes (RLP={} B, SSZ={} B)",
        stats.accounts,
        stats.storage_slots_modified,
        stats.total_storage_writes,
        seq.rlp_size,
        seq.ssz_size
    );
    println!("  BAL Keccak-256  : {}", seq.bal_hash);
    println!("  BAL SSZ Root    : {}", seq.ssz_root);
    println!(
        "  Sequential root : 0x{:016x}",
        seq.final_state.state_root_hash()
    );
    println!(
        "  Parallel root   : 0x{:016x}  [EXACT MATCH]",
        par.final_state.state_root_hash()
    );
    println!(
        "  Phase 0 (EIP-4788 beacon root stored): 0x{:x}",
        par.final_state
            .storage(BEACON_ROOTS_ADDRESS, beacon_root_slot)
    );
    for r in &par.receipts {
        println!(
            "    tx #{}: {:7} | gas={:6} | {}",
            r.tx_index,
            if r.success { "OK" } else { "REVERT" },
            r.gas_used,
            r.revert_reason.as_deref().unwrap_or("committed")
        );
    }
    println!(
        "  Phase 9 (EIP-4895 withdrawals): validator 0xa001 balance = {} wei",
        par.final_state.balance(validator_addr)
    );
    println!(
        "  Final token balances: Alice={}, Bob={}, Carol={}, Dave={}, TotalTransfers={}",
        par.final_state.storage(token, SlotKey::from_u64(1)),
        par.final_state.storage(token, SlotKey::from_u64(2)),
        par.final_state.storage(token, SlotKey::from_u64(3)),
        par.final_state.storage(token, SlotKey::from_u64(4)),
        par.final_state.storage(token, SlotKey::from_u64(0)),
    );

    // Adversarial BAL tampering check (both Keccak-256 header mismatch AND write validation!)
    let mut forged_bal = seq.bal.clone();
    if let Some(acct) = forged_bal.accounts.iter_mut().find(|a| a.address == token) {
        if let Some(sc) = acct.storage_changes.first_mut() {
            sc.changes[0].value += 1;
        }
    }
    let tampered_hdr = execute_full_block_parallel(
        &initial_state,
        &env,
        &txs,
        &sys_ctx,
        &forged_bal,
        Some(seq.bal_hash),
        4,
    );
    assert!(
        matches!(
            tampered_hdr,
            Err(ParallelValidationError::BalHashMismatch { .. })
        ),
        "forged BAL must fail Keccak-256 header hash check"
    );
    let tampered_exec =
        execute_full_block_parallel(&initial_state, &env, &txs, &sys_ctx, &forged_bal, None, 4);
    assert!(
        matches!(
            tampered_exec,
            Err(ParallelValidationError::MissingOrMismatchedWrite { .. })
        ),
        "forged BAL write must also be rejected by execution validation"
    );
    println!(
        "  Adversarial BAL forgery tests: REJECTED at header ({:?}) & execution ({:?}).",
        tampered_hdr.unwrap_err(),
        tampered_exec.unwrap_err()
    );

    // ------------------------------------------------------------------
    // 3. Multi-thread throughput benchmark (200 compute-heavy txs)
    // ------------------------------------------------------------------
    let compute_contract = Address::from_u64(0x2000);
    let mut bench_state = WorldState::new();
    bench_state.set_account(
        compute_contract,
        AccountState {
            balance: 0,
            nonce: 1,
            code: compute_heavy_contract(2_000),
            storage: Default::default(),
        },
    );

    let tx_count = 200usize;
    let mut bench_txs = Vec::with_capacity(tx_count);
    for i in 0..tx_count {
        let sender = Address::from_u64(0x10_000 + i as u64);
        bench_state.set_balance(sender, 1_000_000_000_000);
        // Intentionally share 16 slots across 200 txs so there are heavy cross-tx dependencies!
        let slot = (i % 16) as u64;
        bench_txs.push(Transaction {
            sender,
            to: Some(compute_contract),
            value: 0,
            nonce: 0,
            gas_limit: 500_000,
            gas_price: 15,
            data: compute_calldata(slot, (i + 1) as u64),
        });
    }

    let t0 = Instant::now();
    let bench_seq = execute_block_sequential(&bench_state, &env, &bench_txs);
    let seq_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!("\n[3/3] Parallel Speedup Benchmark ({tx_count} txs over 16 contested slots):");
    println!(
        "  Sequential (1 thread)  : {:7.2} ms | root=0x{:016x}",
        seq_ms,
        bench_seq.final_state.state_root_hash()
    );

    for threads in [2usize, 4, 8] {
        let t1 = Instant::now();
        let bench_par =
            execute_block_parallel(&bench_state, &env, &bench_txs, &bench_seq.bal, threads)
                .expect("benchmark BAL is valid");
        let par_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(bench_seq.receipts, bench_par.receipts);
        assert_eq!(bench_seq.final_state, bench_par.final_state);
        println!(
            "  Parallel   ({threads} threads) : {:7.2} ms | speedup={:.2}x | root=0x{:016x} [MATCH]",
            par_ms,
            seq_ms / par_ms,
            bench_par.final_state.state_root_hash()
        );
    }
}
