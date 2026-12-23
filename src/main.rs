use std::time::Instant;

use parallel_rattle_evm::accesses::{latest_preceding_entry, latest_preceding_spec};
use parallel_rattle_evm::bal::IndexedChange;
use parallel_rattle_evm::encoding::decode_bal_rlp;
use parallel_rattle_evm::evm::op;
use parallel_rattle_evm::system_calls::{
    SystemCallContext, Withdrawal, BEACON_ROOTS_ADDRESS, HISTORY_BUFFER_LENGTH,
};
use parallel_rattle_evm::together::{
    encode_u256_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, summarize_bal, BlockExecutionError, ParallelValidationError,
};
use parallel_rattle_evm::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};
use parallel_rattle_evm::u256::U256;

/// Compile a real Ethereum EVM Token Ledger contract (32-byte ABI arguments + MSTORE + RETURN):
/// - Storage slot 0: total successful transfer count
/// - Storage slot `k` (k >= 1): token balance of account `k`
/// - Calldata (96 bytes): `[from_slot: uint256 | to_slot: uint256 | amount: uint256]`
fn token_ledger_bytecode() -> Vec<u8> {
    let mut code = Vec::new();

    // Load amount = calldata[64], bal_from = SLOAD(calldata[0])
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH0, op::CALLDATALOAD, op::SLOAD,
        op::LT, // bal_from < amount
    ]);
    let jump_dest_patch = code.len() + 1;
    code.extend([op::PUSH1, 0, op::JUMPI]);

    // SSTORE(from_slot, bal_from - amount)
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH0, op::CALLDATALOAD, op::SLOAD,
        op::SUB,
        op::PUSH0, op::CALLDATALOAD,
        op::SSTORE,
    ]);

    // SSTORE(to_slot, SLOAD(to_slot) + amount)
    code.extend([
        op::PUSH1, 64, op::CALLDATALOAD,
        op::PUSH1, 32, op::CALLDATALOAD, op::SLOAD,
        op::ADD,
        op::PUSH1, 32, op::CALLDATALOAD,
        op::SSTORE,
    ]);

    // Increment transfer counter at slot 0, MSTORE at 0, RETURN(0, 32)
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

/// Compile a compute-heavy standard EVM contract iterating `rounds` times before SSTORE + RETURN.
fn compute_heavy_contract(rounds: u64) -> Vec<u8> {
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

fn main() {
    println!("==================================================================");
    println!("  parallel-rattle-evm — EIP-7928 Parallel Ethereum Execution Demo");
    println!("  Prototype U256 EVM | MPT State Roots | 0..n+1 Lifecycle | AnTT");
    println!("==================================================================\n");

    // 1. Accesses.rs preceding-lookup sanity check
    let sample_changes = vec![
        IndexedChange::new(1, U256::from_u64(100)),
        IndexedChange::new(4, U256::from_u64(250)),
        IndexedChange::new(9, U256::from_u64(999)),
    ];
    for q in 0..=11 {
        let fast = latest_preceding_entry(&sample_changes, q);
        let spec = latest_preceding_spec(&sample_changes, q);
        assert_eq!(fast, spec, "binary search diverged from spec at query {q}");
    }
    println!("[1/3] accesses.rs binary-search lookup matches linear spec for all queries 0..=11.");

    // 2. Full 3-phase EIP-7928 block (index 0 syscalls + 8 contested txs + index 9 withdrawals)
    let env = BlockEnv::new(22_000_000, Address::from_u64(0xFEE), 10u64);

    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let carol = Address::from_u64(3);
    let dave = Address::from_u64(4);
    let token = Address::from_u64(0x1000);

    let mut initial_state = WorldState::new();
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

    let txs = vec![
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
            data: token_calldata(1, 4, 700), // runtime REVERT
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
    ];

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

    let seq = execute_full_block_sequential(&initial_state, &env, &txs, &sys_ctx)
        .expect("sequential block must succeed");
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
    assert_eq!(seq.state_root, par.state_root);
    assert_eq!(seq.receipts_root, par.receipts_root);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);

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
    println!("  MPT State Root  : {}  [EXACT MATCH]", par.state_root);
    println!("  MPT Receipts    : {}  [EXACT MATCH]", par.receipts_root);
    println!(
        "  Phase 0 (EIP-4788 beacon root stored): {}",
        par.final_state
            .storage(BEACON_ROOTS_ADDRESS, beacon_root_slot)
            .to_hex()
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

    // Adversarial BAL tampering check
    let mut forged_bal = seq.bal.clone();
    if let Some(acct) = forged_bal.accounts.iter_mut().find(|a| a.address == token) {
        if let Some(sc) = acct.storage_changes.first_mut() {
            sc.changes[0].value = sc.changes[0].value + U256::ONE;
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
    assert!(matches!(
        tampered_hdr,
        Err(BlockExecutionError::Validation(
            ParallelValidationError::BalHashMismatch { .. }
        ))
    ));
    let tampered_exec =
        execute_full_block_parallel(&initial_state, &env, &txs, &sys_ctx, &forged_bal, None, 4);
    assert!(matches!(
        tampered_exec,
        Err(BlockExecutionError::Validation(
            ParallelValidationError::MissingOrMismatchedWrite { .. }
        ))
    ));
    println!("  Adversarial BAL forgery tests: REJECTED at header & execution.");

    // 3. Multi-thread throughput benchmark (200 compute-heavy txs)
    let compute_contract = Address::from_u64(0x2000);
    let mut bench_state = WorldState::new();
    bench_state.set_account(
        compute_contract,
        AccountState {
            balance: U256::ZERO,
            nonce: 1,
            code: compute_heavy_contract(2_000),
            storage: Default::default(),
        },
    );

    let tx_count = 200usize;
    let mut bench_txs = Vec::with_capacity(tx_count);
    let mut bench_env = env.clone();
    bench_env.gas_limit = 200_000_000;
    for i in 0..tx_count {
        let sender = Address::from_u64(0x10_000 + i as u64);
        bench_state.set_balance(sender, 1_000_000_000_000u64);
        let slot = (i % 16) as u64;
        bench_txs.push(Transaction {
            sender,
            to: Some(compute_contract),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 500_000,
            gas_price: U256::from_u64(15),
            data: compute_calldata(slot, (i + 1) as u64),
        });
    }

    // Warm up once, then report the median of BENCH_RUNS timed runs per mode, so a
    // cold first run cannot inflate the speed-up. Timings include single-threaded work
    // (state root, BAL encoding and hashing) and depend on the machine and its load.
    const BENCH_RUNS: usize = 7;
    fn median_ms(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(|a, b| a.total_cmp(b));
        samples[samples.len() / 2]
    }

    let bench_seq = execute_block_sequential(&bench_state, &bench_env, &bench_txs)
        .expect("benchmark sequential must succeed");
    let seq_ms = median_ms(
        (0..BENCH_RUNS)
            .map(|_| {
                let t0 = Instant::now();
                let r = execute_block_sequential(&bench_state, &bench_env, &bench_txs)
                    .expect("benchmark sequential must succeed");
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(r.state_root, bench_seq.state_root);
                ms
            })
            .collect(),
    );

    println!(
        "\n[3/3] Parallel Speedup Benchmark ({tx_count} txs over 16 contested slots, median of {BENCH_RUNS} runs):"
    );
    println!(
        "  Sequential (1 thread)  : {:7.2} ms | MPT={}",
        seq_ms,
        bench_seq.state_root.short_hex()
    );

    for threads in [2usize, 4, 8] {
        let mut samples = Vec::with_capacity(BENCH_RUNS);
        let mut last = None;
        for _ in 0..=BENCH_RUNS {
            let t1 = Instant::now();
            let bench_par = execute_block_parallel(
                &bench_state,
                &bench_env,
                &bench_txs,
                &bench_seq.bal,
                threads,
            )
            .expect("benchmark BAL is valid");
            samples.push(t1.elapsed().as_secs_f64() * 1000.0);
            last = Some(bench_par);
        }
        samples.remove(0); // warm-up run
        let par_ms = median_ms(samples);
        let bench_par = last.expect("at least one run");
        assert_eq!(bench_seq.receipts, bench_par.receipts);
        assert_eq!(bench_seq.final_state, bench_par.final_state);
        assert_eq!(bench_seq.state_root, bench_par.state_root);
        println!(
            "  Parallel   ({threads} threads) : {:7.2} ms | speedup={:.2}x | MPT={} [MATCH]",
            par_ms,
            seq_ms / par_ms,
            bench_par.state_root.short_hex()
        );
    }
    println!("  (Timings vary with the machine and its load; on blocks of plain ETH transfers");
    println!("   there is no speed-up, because single-threaded state-root work dominates.)");
}
