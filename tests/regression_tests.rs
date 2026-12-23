//! Regression tests for bugs found in the December 2026 review (see `docs/audit.md`).

use parallel_rattle_evm::crypto::{keccak256, Hash256};
use parallel_rattle_evm::encoding::{decode_bal_rlp, RlpError};
use parallel_rattle_evm::evm::{execute_tx, op};
use parallel_rattle_evm::mpt::{bloom_add, logs_bloom, receipts_trie_root};
use parallel_rattle_evm::types::{
    AccountState, Address, BlockEnv, Log, Transaction, TxReceipt, WorldState,
};
use parallel_rattle_evm::u256::U256;

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn call_contract(code: Vec<u8>, gas_limit: u64) -> parallel_rattle_evm::types::TxExecutionOutcome {
    let alice = Address::from_u64(1);
    let contract = Address::from_u64(2);
    let mut state = WorldState::new();
    state.set_balance(alice, 1_000_000_000u64);
    state.set_account(
        contract,
        AccountState {
            nonce: 1,
            balance: U256::from_u64(1000),
            code,
            ..Default::default()
        },
    );
    let tx = Transaction {
        sender: alice,
        to: Some(contract),
        value: U256::ZERO,
        nonce: 0,
        gas_limit,
        gas_price: U256::ONE,
        data: vec![],
    };
    execute_tx(
        &state,
        &BlockEnv::new(1, Address::from_u64(9), 1u64),
        &tx,
        1,
    )
    .expect("transaction must be valid")
}

/// Review bug: Solidity's `to.call{value: 1}("")` passes a zero-length argument
/// slice at offset 0x80 while memory is still empty, which used to panic on
/// `memory[0x80..0x80]` and take the whole block down.
#[test]
fn solidity_style_eth_transfer_does_not_panic() {
    // mstore(0x40, 0x80); call(gas, 0xd00d, 1, 0x80, 0, 0x80, 0); stop
    let code = vec![
        0x60, 0x80, 0x60, 0x40, 0x52, 0x5f, 0x60, 0x80, 0x5f, 0x60, 0x80, 0x60, 0x01, 0x61, 0xd0,
        0x0d, 0x5a, 0xf1, 0x00,
    ];
    let out = call_contract(code, 100_000);
    assert!(out.receipt.success, "{:?}", out.receipt.revert_reason);
    let recipient = Address::from_u64(0xd00d);
    assert_eq!(out.trace.balance_writes.get(&recipient), Some(&U256::ONE));
}

/// Every opcode that takes a (offset, length) memory range must accept a
/// zero length at an offset far past the end of memory, up to 2^256 - 1, without expanding it.
#[test]
fn zero_length_memory_ranges_at_huge_offsets_do_not_panic() {
    let push4 = vec![op::PUSH1 + 3, 0x00, 0x10, 0x00, 0x00];
    let mut push32_max = vec![op::PUSH32];
    push32_max.extend([0xff; 32]);
    for push_offset in [push4, push32_max] {
        let far = |code: &mut Vec<u8>| code.extend(&push_offset);
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            (
                "KECCAK256",
                {
                    let mut c = vec![op::PUSH0];
                    far(&mut c);
                    c.extend([op::KECCAK256, op::STOP]);
                    c
                },
                true,
            ),
            (
                "LOG0",
                {
                    let mut c = vec![op::PUSH0];
                    far(&mut c);
                    c.extend([op::LOG0, op::STOP]);
                    c
                },
                true,
            ),
            (
                "RETURN",
                {
                    let mut c = vec![op::PUSH0];
                    far(&mut c);
                    c.push(op::RETURN);
                    c
                },
                true,
            ),
            (
                "REVERT",
                {
                    let mut c = vec![op::PUSH0];
                    far(&mut c);
                    c.push(op::REVERT);
                    c
                },
                false,
            ),
            (
                "CALLDATACOPY",
                {
                    let mut c = vec![op::PUSH0, op::PUSH0];
                    far(&mut c);
                    c.extend([op::CALLDATACOPY, op::STOP]);
                    c
                },
                true,
            ),
            (
                "CODECOPY",
                {
                    let mut c = vec![op::PUSH0, op::PUSH0];
                    far(&mut c);
                    c.extend([op::CODECOPY, op::STOP]);
                    c
                },
                true,
            ),
            (
                "RETURNDATACOPY",
                {
                    let mut c = vec![op::PUSH0, op::PUSH0];
                    far(&mut c);
                    c.extend([op::RETURNDATACOPY, op::STOP]);
                    c
                },
                true,
            ),
            (
                "STATICCALL args+ret",
                {
                    // staticcall(gas, 0xd00d, far, 0, far, 0)
                    let mut c = vec![op::PUSH0];
                    far(&mut c);
                    c.push(op::PUSH0);
                    far(&mut c);
                    c.extend([op::PUSH1 + 1, 0xd0, 0x0d, op::GAS, op::STATICCALL, op::STOP]);
                    c
                },
                true,
            ),
        ];
        for (name, code, expect_success) in cases {
            let out = call_contract(code, 200_000);
            assert_eq!(
                out.receipt.success, expect_success,
                "{name} at {push_offset:02x?}: {:?}",
                out.receipt.revert_reason
            );
            // A zero-length access must not be charged for memory expansion.
            assert!(
                out.receipt.gas_used < 21_000 + 3_000,
                "{name} at {push_offset:02x?} charged {} gas",
                out.receipt.gas_used
            );
        }
    }
}

/// The zero-length rule must not excuse other bad ranges: a non-empty range at
/// 2^256 - 1 runs out of gas, and EIP-211 makes RETURNDATACOPY fail when its source
/// is past the end of the return data even if the length is 0.
#[test]
fn non_empty_or_out_of_bounds_ranges_at_huge_offsets_still_fail() {
    let mut max = vec![op::PUSH32];
    max.extend([0xff; 32]);
    let keccak = [&[op::PUSH1, 1], &max[..], &[op::KECCAK256, op::STOP]].concat();
    let huge_size = [&max[..], &[op::PUSH0, op::KECCAK256, op::STOP]].concat();
    let returndata = [
        &[op::PUSH0],
        &max[..],
        &[op::PUSH0, op::RETURNDATACOPY, op::STOP],
    ]
    .concat();
    for (name, code) in [
        ("KECCAK256 offset", keccak),
        ("KECCAK256 size", huge_size),
        ("RETURNDATACOPY source", returndata),
    ] {
        let out = call_contract(code, 200_000);
        assert!(!out.receipt.success, "{name}");
        assert_eq!(out.receipt.gas_used, 200_000, "{name}");
    }
}

/// Gas must bound the work a call can cause. Each case makes over 100,000 cheap
/// calls that would touch megabytes each if memory were allocated before its gas is
/// charged, or if arguments were copied on every call. With work bounded by gas, 40M gas
/// takes milliseconds; the limit leaves room for slow, busy machines.
#[test]
fn cheap_calls_cannot_force_megabytes_of_memory_work() {
    let alice = Address::from_u64(1);
    let caller = Address::from_u64(0xa);
    let callee = Address::from_u64(0xb);
    // mload(0x3fffe0): costs far more than the 100 gas the callee is given.
    let unaffordable = vec![op::PUSH1 + 2, 0x3f, 0xff, 0xe0, op::MLOAD];
    // mstore8(0x2fffff, 0): pays once for 3 MiB of memory in the caller.
    let expand = vec![op::PUSH0, op::PUSH1 + 2, 0x2f, 0xff, 0xff, op::MSTORE8];
    for (name, setup, args_size, callee_code) in [
        ("unaffordable expansion", vec![], 0u8, unaffordable),
        ("large arguments", expand, 0x30, vec![op::STOP]),
    ] {
        // do { staticcall(100, callee, 0, args_size << 16, 0, 0) } while gas() > 5000
        let mut code: Vec<u8> = setup;
        let loop_start = code.len() as u8;
        code.extend([op::JUMPDEST, op::PUSH0, op::PUSH0]);
        code.extend([op::PUSH1 + 2, args_size, 0, 0, op::PUSH0]);
        code.extend([op::PUSH1, 0x0b, op::PUSH1, 100, op::STATICCALL, op::POP]);
        code.extend([op::PUSH1 + 1, 0x13, 0x88, op::GAS, op::GT]);
        code.extend([op::PUSH1, loop_start, op::JUMPI, op::STOP]);

        let mut state = WorldState::new();
        state.set_balance(alice, 1_000_000_000u64);
        for (address, code) in [(caller, code), (callee, callee_code)] {
            state.set_account(
                address,
                AccountState {
                    nonce: 1,
                    code,
                    ..Default::default()
                },
            );
        }
        let tx = Transaction {
            sender: alice,
            to: Some(caller),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 40_000_000,
            gas_price: U256::ONE,
            data: vec![],
        };
        let env = BlockEnv::new(1, Address::from_u64(9), 1u64);
        let start = std::time::Instant::now();
        let out = execute_tx(&state, &env, &tx, 1).unwrap();
        let elapsed = start.elapsed();
        assert!(out.receipt.success, "{name}: {:?}", out.receipt.revert_reason);
        assert!(out.receipt.gas_used > 39_990_000, "{name}");
        assert!(elapsed.as_secs() < 3, "{name} took {elapsed:?}");
    }
}

/// Review bug: a long-form RLP length prefix close to `usize::MAX` overflowed
/// `1 + ll + len` (a panic in debug builds, a wrapped bounds check in release).
#[test]
fn rlp_decoder_rejects_huge_length_prefixes_without_panicking() {
    let inputs: Vec<Vec<u8>> = vec![
        vec![0xff; 9],
        vec![0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0xf8, 0xff],
        vec![0xb8, 0xff],
        vec![0xfb, 0xff, 0xff, 0xff, 0xff],
        {
            // A list header claiming `usize::MAX - 8` bytes.
            let mut v = vec![0xff];
            v.extend((usize::MAX - 8).to_be_bytes());
            v
        },
    ];
    for input in inputs {
        let res = decode_bal_rlp(&input);
        assert!(res.is_err(), "input {input:02x?} must be rejected");
        assert_ne!(res, Err(RlpError::TrailingBytes));
    }
}

/// Fuzz the strict RLP decoder with short random inputs: it may reject them,
/// but it must never panic.
#[test]
fn rlp_decoder_never_panics_on_random_input() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x % 24) as usize;
        let mut buf = Vec::with_capacity(len);
        let mut y = x;
        for _ in 0..len {
            y = y
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let b = (y >> 56) as u8;
            // Bias towards list and long-form prefixes.
            buf.push(if y & 3 == 0 { 0xf8 | (b & 7) } else { b });
        }
        let _ = decode_bal_rlp(&buf);
    }
}

/// Official vector: go-ethereum's `cmd/evm/README.md` t8n example (one successful
/// 21,000-gas transfer, no logs) reports this receipts root. It used to differ
/// because the logs bloom was left out of the receipt encoding.
#[test]
fn receipts_root_matches_go_ethereum_t8n_example() {
    let receipt = TxReceipt {
        tx_index: 1,
        success: true,
        gas_used: 21_000,
        return_data: vec![],
        logs: vec![],
        revert_reason: None,
    };
    assert_eq!(
        receipts_trie_root(&[receipt]),
        Hash256(hex32(
            "056b23fbba480696b65fe5a59b8f2148a1299103c4f57df839233af2cf4ca2d2"
        ))
    );
}

/// Official vector: go-ethereum `core/types/bloom9_test.go` `TestBloomExtensively`.
#[test]
fn logs_bloom_matches_go_ethereum_vector() {
    let mut bloom = [0u8; 256];
    for i in 0..100 {
        bloom_add(
            &mut bloom,
            format!("xxxxxxxxxx data {i} yyyyyyyyyyyyyy").as_bytes(),
        );
    }
    assert_eq!(
        keccak256(&bloom),
        Hash256(hex32(
            "c8d3ca65cdb4874300a9e39475508f23ed6da09fdbc487f89a2dcf50b09eb263"
        ))
    );
}

#[test]
fn logs_bloom_sets_bits_for_address_and_topics() {
    assert_eq!(logs_bloom(&[]), [0u8; 256]);
    let log = Log {
        address: Address::from_u64(0x1234),
        topics: vec![Hash256([7u8; 32])],
        data: vec![1, 2, 3],
    };
    let bloom = logs_bloom(std::slice::from_ref(&log));
    let mut expected = [0u8; 256];
    bloom_add(&mut expected, &log.address.0);
    bloom_add(&mut expected, &log.topics[0].0);
    assert_eq!(bloom, expected);
    assert!(bloom.iter().map(|b| b.count_ones()).sum::<u32>() >= 1);
    // Data is not part of the bloom.
    let mut no_data = log.clone();
    no_data.data.clear();
    assert_eq!(logs_bloom(&[no_data]), bloom);
}

/// A reverted sub-call must undo exactly its own writes (journal-based revert),
/// including transient storage, while the caller's earlier writes survive.
#[test]
fn reverted_subcall_undoes_only_its_own_writes() {
    let alice = Address::from_u64(1);
    let outer = Address::from_u64(0xa);
    let inner = Address::from_u64(0xb);
    // inner: if calldatasize() == 0 { sstore(1, 0x22); tstore(1, 0x33); revert(0, 0) }
    //        return tload(1) + 0x44
    let inner_code = vec![
        op::CALLDATASIZE,
        op::PUSH1,
        17,
        op::JUMPI,
        op::PUSH1,
        0x22,
        op::PUSH1,
        1,
        op::SSTORE,
        op::PUSH1,
        0x33,
        op::PUSH1,
        1,
        op::TSTORE,
        op::PUSH0,
        op::PUSH0,
        op::REVERT,
        op::JUMPDEST,
        op::PUSH1,
        1,
        op::TLOAD,
        op::PUSH1,
        0x44,
        op::ADD,
        op::PUSH0,
        op::MSTORE,
        op::PUSH1,
        32,
        op::PUSH0,
        op::RETURN,
    ];
    // outer: sstore(1, 0x11); call(gas, inner, 0, 0, 0, 0, 0); sstore(2, success)
    //        call(gas, inner, 0, 0, 1, 0, 32); sstore(3, mload(0))
    let outer_code = vec![
        op::PUSH1,
        0x11,
        op::PUSH1,
        1,
        op::SSTORE,
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::PUSH1,
        0x0b,
        op::GAS,
        op::CALL,
        op::PUSH1,
        2,
        op::SSTORE,
        op::PUSH1,
        32,
        op::PUSH0,
        op::PUSH1,
        1,
        op::PUSH0,
        op::PUSH0,
        op::PUSH1,
        0x0b,
        op::GAS,
        op::CALL,
        op::POP,
        op::PUSH0,
        op::MLOAD,
        op::PUSH1,
        3,
        op::SSTORE,
        op::STOP,
    ];
    let mut state = WorldState::new();
    state.set_balance(alice, 1_000_000_000u64);
    state.set_account(
        outer,
        AccountState {
            nonce: 1,
            code: outer_code,
            ..Default::default()
        },
    );
    state.set_account(
        inner,
        AccountState {
            nonce: 1,
            code: inner_code,
            ..Default::default()
        },
    );
    let tx = Transaction {
        sender: alice,
        to: Some(outer),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 200_000,
        gas_price: U256::ONE,
        data: vec![],
    };
    let out = execute_tx(
        &state,
        &BlockEnv::new(1, Address::from_u64(9), 1u64),
        &tx,
        1,
    )
    .unwrap();
    assert!(out.receipt.success);
    let w = &out.trace.storage_writes;
    use parallel_rattle_evm::types::SlotKey;
    assert_eq!(
        w.get(&(outer, SlotKey::from_u64(1))),
        Some(&U256::from_u64(0x11))
    );
    assert_eq!(
        w.get(&(outer, SlotKey::from_u64(2))),
        None,
        "CALL must return 0 (stored as no-op)"
    );
    assert_eq!(
        w.get(&(outer, SlotKey::from_u64(3))),
        Some(&U256::from_u64(0x44)),
        "EIP-1153: the reverted TSTORE must read back as 0"
    );
    assert!(
        w.keys().all(|(a, _)| *a != inner),
        "inner writes must be reverted: {w:?}"
    );
}

/// A contract that calls itself until the call-depth limit must not overflow the stack
/// of a parallel worker (an overflow aborts the whole process; it cannot be caught).
/// Unoptimised builds need about 3 MiB for 64 nested frames, more than the 2 MiB
/// default, so the executor gives its workers `EVM_THREAD_STACK_BYTES`. This test runs
/// on a thread of that size too, as the documentation of `execute_tx` asks callers to.
#[test]
fn self_recursive_calls_hit_the_depth_limit_without_stack_overflow() {
    use parallel_rattle_evm::together::{execute_block_parallel, execute_block_sequential};
    let alice = Address::from_u64(1);
    let me = Address::from_u64(0xc0de);
    // call(gas, address(), 0, 0, 0, 0, 0); sstore(0, 1); stop
    let code = vec![
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::PUSH0,
        op::ADDRESS,
        op::GAS,
        op::CALL,
        op::POP,
        op::PUSH1,
        1,
        op::PUSH0,
        op::SSTORE,
        op::STOP,
    ];
    let mut state = WorldState::new();
    state.set_balance(alice, U256::from_u64(u64::MAX));
    state.set_account(
        me,
        AccountState {
            nonce: 1,
            code,
            ..Default::default()
        },
    );
    let tx = Transaction {
        sender: alice,
        to: Some(me),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 30_000_000,
        gas_price: U256::ONE,
        data: vec![],
    };
    let env = BlockEnv::new(1, Address::from_u64(9), 1u64);
    let txs = [tx];
    let handle = std::thread::Builder::new()
        .stack_size(parallel_rattle_evm::evm::EVM_THREAD_STACK_BYTES)
        .spawn(move || {
            let seq = execute_block_sequential(&state, &env, &txs).expect("valid block");
            let par = execute_block_parallel(&state, &env, &txs, &seq.bal, 2).expect("valid BAL");
            assert_eq!(seq.state_root, par.state_root);
            seq.receipts[0].success
        })
        .unwrap();
    assert!(handle.join().expect("no stack overflow or panic"));
}

/// EIP-2681: a sender at nonce `2^64 - 1` is rejected instead of overflowing `nonce + 1`.
#[test]
fn nonce_at_u64_max_is_an_invalid_transaction() {
    use parallel_rattle_evm::types::InvalidTransactionError;
    let alice = Address::from_u64(1);
    let mut state = WorldState::new();
    state.set_balance(alice, 1_000_000_000u64);
    state.set_nonce(alice, u64::MAX);
    let tx = Transaction {
        sender: alice,
        to: Some(Address::from_u64(2)),
        value: U256::ZERO,
        nonce: u64::MAX,
        gas_limit: 21_000,
        gas_price: U256::ONE,
        data: vec![],
    };
    let res = execute_tx(&state, &BlockEnv::new(1, Address::from_u64(9), 1u64), &tx, 1);
    assert_eq!(
        res.err(),
        Some(InvalidTransactionError::NonceMaxValue { tx_index: 1 })
    );
}
