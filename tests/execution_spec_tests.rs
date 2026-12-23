//! Hand-written execution tests and a randomized differential test suite.
//! (The official Ethereum state tests are run by `tests/official_state_tests.rs`.)
//!
//! Covers:
//! 1. Official Ethereum Yellow Paper MPT test vectors (`EMPTY_TRIE_ROOT`, `TrieTests`)
//! 2. Strict canonical RLP rejection (non-canonical single byte, overlong length, leading zeros)
//! 3. Complete EIP-7928 BAL invariants (disjoint changes/reads, non-empty SlotChanges, no phantom accounts/reads)
//! 4. Strict invalid transaction vs. runtime REVERT distinction (nonce, base_fee, intrinsic gas, block gas limit)
//! 5. Prototype EVM opcode & EIP semantics (U256 math, JUMPDEST skipping PUSH data, KECCAK256, TLOAD/TSTORE, STATICCALL, DELEGATECALL, LOG1, CREATE address)
//! 6. Hardened JSON parser rejection tests
//! 7. Randomized differential testing across 100 multi-tx blocks (Sequential vs Parallel MPT state root, receipts root, BAL hash, SSZ root)

use parallel_rattle_evm::bal::{
    AccountChanges, BalInvariantError, BlockAccessList, IndexedChange, SlotChanges,
};
use parallel_rattle_evm::crypto::{keccak256, Hash256};
use parallel_rattle_evm::encoding::{decode_bal_rlp, encode_bal_rlp, RlpError};
use parallel_rattle_evm::evm::{create_address, execute_tx, op, wrap_initcode};
use parallel_rattle_evm::json::{parse_json, JsonError};
use parallel_rattle_evm::mpt::mpt_root;
use parallel_rattle_evm::system_calls::{SystemCallContext, Withdrawal};
use parallel_rattle_evm::together::{
    encode_u256_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, BlockExecutionError, ParallelValidationError,
};
use parallel_rattle_evm::types::{
    AccountState, Address, BlockEnv, InvalidTransactionError, SlotKey, Transaction, WorldState,
};
use parallel_rattle_evm::u256::U256;
use parallel_rattle_evm::web_api::token_ledger_bytecode;

// ============================================================================
// 1. Official Ethereum MPT Test Vectors (Yellow Paper / ethereum/tests)
// ============================================================================

#[test]
fn mpt_matches_official_ethereum_trie_test_vectors() {
    // Empty trie root
    assert_eq!(mpt_root(&[]), Hash256::EMPTY_TRIE_ROOT);
    assert_eq!(
        Hash256::EMPTY_TRIE_ROOT.to_hex(),
        "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    );

    // Official `ethereum/tests` TrieTests vector:
    // ["do","verb"], ["ether","wookiedoo"], ["horse","stallion"], ["shaman","horse"],
    // ["doge","coin"], ["ether",null], ["dog","puppy"], ["shaman",null]
    let entries = vec![
        (b"do".to_vec(), b"verb".to_vec()),
        (b"ether".to_vec(), b"wookiedoo".to_vec()),
        (b"horse".to_vec(), b"stallion".to_vec()),
        (b"shaman".to_vec(), b"horse".to_vec()),
        (b"doge".to_vec(), b"coin".to_vec()),
        (b"ether".to_vec(), vec![]), // deletion
        (b"dog".to_vec(), b"puppy".to_vec()),
        (b"shaman".to_vec(), vec![]), // deletion
    ];
    let root = mpt_root(&entries);
    // Official Ethereum `ethereum/tests` TrieTests `puppy` root for
    // ("do":"verb", "dog":"puppy", "doge":"coin", "horse":"stallion")
    assert_eq!(
        root.to_hex(),
        "0x5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84"
    );

    // Order-independence check: inserting the surviving 4 pairs in reverse order yields the exact same root!
    let reversed = vec![
        (b"horse".to_vec(), b"stallion".to_vec()),
        (b"doge".to_vec(), b"coin".to_vec()),
        (b"dog".to_vec(), b"puppy".to_vec()),
        (b"do".to_vec(), b"verb".to_vec()),
    ];
    assert_eq!(mpt_root(&reversed), root);
}

// ============================================================================
// 2. Strict Canonical RLP & Full 256-bit Round-Trip Tests
// ============================================================================

#[test]
fn canonical_rlp_rejects_malformed_and_roundtrips_u256_max() {
    // Non-canonical single byte (< 0x80 prefixed with 0x81) inside outer list: [0x81, 0x05]
    // Wrap in valid account structure or test outer list:
    // Outer list with non-canonical long length (0xf8 0x00 for empty list)
    assert_eq!(
        decode_bal_rlp(&[0xf8, 0x00]),
        Err(RlpError::NonCanonicalLength)
    );
    // Non-canonical long length (< 56): 0xf8 0x01 0xc0
    assert_eq!(
        decode_bal_rlp(&[0xf8, 0x01, 0xc0]),
        Err(RlpError::NonCanonicalLength)
    );
    // Trailing garbage after empty list
    assert_eq!(decode_bal_rlp(&[0xc0, 0x00]), Err(RlpError::TrailingBytes));

    // Full 256-bit U256::MAX storage value and balance round-trip
    let bal = BlockAccessList::new(vec![AccountChanges {
        address: Address::from_u64(0x1234),
        storage_changes: vec![SlotChanges {
            slot: SlotKey::from_u256(U256::MAX),
            changes: vec![IndexedChange::new(1, U256::MAX)],
        }],
        storage_reads: vec![SlotKey::from_u64(0)],
        balance_changes: vec![IndexedChange::new(1, U256::MAX)],
        nonce_changes: vec![IndexedChange::new(1, u64::MAX)],
        code_changes: vec![IndexedChange::new(1, vec![0x60, 0x00, 0x56])],
    }]);
    let rlp = encode_bal_rlp(&bal);
    let decoded = decode_bal_rlp(&rlp).expect("canonical U256::MAX BAL must decode");
    assert_eq!(decoded, bal);

    // Non-canonical single byte inside RLP (0x05 prefixed with 0x81) is immediately rejected
    let bad_single = vec![0xc2, 0x81, 0x05];
    assert_eq!(
        decode_bal_rlp(&bad_single),
        Err(RlpError::NonCanonicalSingleByte)
    );
    let bad_acct = vec![0xc3, 0xc2, 0x81, 0x05];
    assert_eq!(
        decode_bal_rlp(&bad_acct),
        Err(RlpError::NonCanonicalSingleByte)
    );
}

// ============================================================================
// 3. Complete BAL Invariants (Disjointness, Non-Empty, No Phantom Accounts/Reads)
// ============================================================================

#[test]
fn complete_bal_validation_rejects_disjointness_empty_changes_and_phantom_reads() {
    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let ghost = Address::from_u64(0x9999);

    // 1. Slot appearing in BOTH storage_changes and storage_reads
    let dup_slot = BlockAccessList::new(vec![AccountChanges {
        address: alice,
        storage_changes: vec![SlotChanges {
            slot: SlotKey::from_u64(7),
            changes: vec![IndexedChange::new(1, U256::ONE)],
        }],
        storage_reads: vec![SlotKey::from_u64(7)],
        balance_changes: vec![],
        nonce_changes: vec![],
        code_changes: vec![],
    }]);
    assert!(matches!(
        dup_slot.validate_ordering_range(1, 1),
        Err(BalInvariantError::SlotInBothChangesAndReads { .. })
    ));

    // 2. Empty SlotChanges.changes
    let empty_sc = BlockAccessList::new(vec![AccountChanges {
        address: alice,
        storage_changes: vec![SlotChanges {
            slot: SlotKey::from_u64(7),
            changes: vec![],
        }],
        storage_reads: vec![],
        balance_changes: vec![],
        nonce_changes: vec![],
        code_changes: vec![],
    }]);
    assert!(matches!(
        empty_sc.validate_ordering_range(1, 1),
        Err(BalInvariantError::EmptySlotChanges { .. })
    ));

    // 3. Index 0 rejected in tx-only block (min_index = 1)
    let bad_idx = BlockAccessList::new(vec![AccountChanges {
        address: alice,
        storage_changes: vec![],
        storage_reads: vec![],
        balance_changes: vec![IndexedChange::new(0, U256::ONE)],
        nonce_changes: vec![],
        code_changes: vec![],
    }]);
    assert!(matches!(
        bad_idx.validate_ordering_range(1, 1),
        Err(BalInvariantError::IndexOutOfRange { .. })
    ));

    // 4. Phantom untouched account & phantom storage_read rejected by parallel validator
    let env = BlockEnv::new(1, Address::from_u64(0xFEE), 10u64);
    let mut s0 = WorldState::new();
    s0.set_balance(alice, 10_000_000u64);
    let txs = vec![Transaction {
        sender: alice,
        to: Some(bob),
        value: U256::from_u64(100),
        nonce: 0,
        gas_limit: 21_000,
        gas_price: U256::from_u64(10),
        data: vec![],
    }];
    let seq = execute_block_sequential(&s0, &env, &txs).unwrap();

    // Inject phantom account `ghost` (sorted at end)
    let mut with_ghost = seq.bal.clone();
    with_ghost.accounts.push(AccountChanges {
        address: ghost,
        storage_changes: vec![],
        storage_reads: vec![],
        balance_changes: vec![],
        nonce_changes: vec![],
        code_changes: vec![],
    });
    let err = execute_block_parallel(&s0, &env, &txs, &with_ghost, 2).unwrap_err();
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::PhantomBalAccount { address })
        if address == ghost
    ));

    // Inject phantom unread storage slot into `alice`
    let mut with_phantom_read = seq.bal.clone();
    with_phantom_read
        .accounts
        .iter_mut()
        .find(|a| a.address == alice)
        .unwrap()
        .storage_reads
        .push(SlotKey::from_u64(42));
    let err = execute_block_parallel(&s0, &env, &txs, &with_phantom_read, 2).unwrap_err();
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::PhantomBalStorageRead { .. })
    ));
}

// ============================================================================
// 4. Strict Invalid Transaction vs. Runtime REVERT Consensus Rules
// ============================================================================

#[test]
fn distinguishes_invalid_transactions_from_runtime_reverts() {
    let env = BlockEnv::new(10, Address::from_u64(0xFEE), 100u64);
    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let mut s0 = WorldState::new();
    s0.set_balance(alice, 10_000_000u64);

    // 1. Nonce mismatch -> InvalidTransaction
    let bad_nonce = Transaction {
        sender: alice,
        to: Some(bob),
        value: U256::ZERO,
        nonce: 5,
        gas_limit: 21_000,
        gas_price: U256::from_u64(100),
        data: vec![],
    };
    assert!(matches!(
        execute_tx(&s0, &env, &bad_nonce, 1),
        Err(InvalidTransactionError::NonceMismatch { expected: 0, got: 5, .. })
    ));

    // 2. Gas price below base_fee -> InvalidTransaction
    let low_fee = Transaction {
        sender: alice,
        to: Some(bob),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 21_000,
        gas_price: U256::from_u64(99),
        data: vec![],
    };
    assert!(matches!(
        execute_tx(&s0, &env, &low_fee, 1),
        Err(InvalidTransactionError::GasPriceBelowBaseFee { .. })
    ));

    // 3. Calldata pushes intrinsic gas above gas_limit -> InvalidTransaction
    let low_gas = Transaction {
        sender: alice,
        to: Some(bob),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 21_010, // needs 21_000 + 16*2 = 21_032
        gas_price: U256::from_u64(100),
        data: vec![0xaa, 0xbb],
    };
    assert!(matches!(
        execute_tx(&s0, &env, &low_gas, 1),
        Err(InvalidTransactionError::IntrinsicGasTooHigh { intrinsic_gas: 21_032, .. })
    ));

    // 4. Insufficient balance -> InvalidTransaction
    let broke = Transaction {
        sender: alice,
        to: Some(bob),
        value: U256::from_u64(50_000_000),
        nonce: 0,
        gas_limit: 21_000,
        gas_price: U256::from_u64(100),
        data: vec![],
    };
    assert!(matches!(
        execute_tx(&s0, &env, &broke, 1),
        Err(InvalidTransactionError::InsufficientBalance { .. })
    ));

    // 5. Block gas limit exceeded -> InvalidTransaction
    let mut tiny_env = env.clone();
    tiny_env.gas_limit = 30_000;
    let two_txs = vec![
        Transaction {
            sender: alice,
            to: Some(bob),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(100),
            data: vec![],
        },
        Transaction {
            sender: alice,
            to: Some(bob),
            value: U256::ZERO,
            nonce: 1,
            gas_limit: 21_000,
            gas_price: U256::from_u64(100),
            data: vec![],
        },
    ];
    assert!(matches!(
        execute_block_sequential(&s0, &tiny_env, &two_txs),
        Err(BlockExecutionError::InvalidTransaction(
            InvalidTransactionError::BlockGasLimitExceeded { tx_index: 2, .. }
        ))
    ));

    // 6. Runtime REVERT IS a valid transaction (increments nonce, charges gas, rolls back SSTORE)
    let rev_contract = Address::from_u64(0x555);
    s0.set_account(
        rev_contract,
        AccountState {
            balance: U256::ZERO,
            nonce: 1,
            // SSTORE(0, 999); PUSH0; PUSH0; REVERT
            code: vec![
                op::PUSH1, 99, op::PUSH0, op::SSTORE, op::PUSH0, op::PUSH0, op::REVERT,
            ],
            storage: Default::default(),
        },
    );
    let rev_tx = Transaction {
        sender: alice,
        to: Some(rev_contract),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 100_000,
        gas_price: U256::from_u64(100),
        data: vec![],
    };
    let res = execute_block_sequential(&s0, &env, &[rev_tx]).expect("runtime REVERT is a valid block");
    assert!(!res.receipts[0].success);
    assert!(res.receipts[0].gas_used > 21_000);
    assert_eq!(res.final_state.nonce(alice), 1);
    assert_eq!(
        res.final_state.storage(rev_contract, SlotKey::from_u64(0)),
        U256::ZERO
    );
}

// ============================================================================
// 5. Prototype EVM Opcode & EIP Semantics Tests
// ============================================================================

#[test]
fn evm_semantics_u256_jumpdest_keccak_tstore_staticcall_delegatecall_logs() {
    let env = BlockEnv::new(100, Address::from_u64(0xFEE), 1u64);
    let alice = Address::from_u64(1);
    let mut s0 = WorldState::new();
    s0.set_balance(alice, 1_000_000_000u64);

    // A. Official Yellow Paper CREATE address test vector:
    // sender = 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0, nonce = 0
    // expected = 0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d
    let yp_sender = Address([
        0x6a, 0xc7, 0xea, 0x33, 0xf8, 0x83, 0x1e, 0xa9, 0xdc, 0xc5, 0x33, 0x93, 0xaa, 0xa8, 0x8b,
        0x25, 0xa7, 0x85, 0xdb, 0xf0,
    ]);
    assert_eq!(
        format!("{}", create_address(yp_sender, 0)),
        "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"
    );

    // B. JUMPDEST inside PUSH1 immediate MUST NOT be a valid jump target!
    // Byte 0: PUSH1 0x5b (byte 1 is 0x5b inside PUSH1 immediate!)
    // Byte 2: POP
    // Byte 3: PUSH1 0x01; JUMP  -> attempts to jump to pc=1 (the 0x5b data byte!) -> MUST FAIL
    let bad_jump_contract = Address::from_u64(0x201);
    s0.set_account(
        bad_jump_contract,
        AccountState {
            code: vec![op::PUSH1, 0x5b, op::POP, op::PUSH1, 1, op::JUMP],
            ..Default::default()
        },
    );
    let res = execute_tx(
        &s0,
        &env,
        &Transaction {
            sender: alice,
            to: Some(bad_jump_contract),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 50_000,
            gas_price: U256::from_u64(1),
            data: vec![],
        },
        1,
    )
    .unwrap();
    assert!(!res.receipt.success);
    assert_eq!(
        res.receipt.revert_reason.as_deref(),
        Some("invalid jump destination")
    );

    // C. EIP-1153 TSTORE/TLOAD + KECCAK256 + LOG1 + MSTORE/RETURN
    // Contract stores 0xabcd in transient slot 3, reads it via TLOAD, stores in memory[0..32],
    // hashes memory[0..32] via KECCAK256, emits LOG1(topic=hash, data=memory[0..32]), and returns hash!
    let eip1153_contract = Address::from_u64(0x202);
    s0.set_account(
        eip1153_contract,
        AccountState {
            code: vec![
                op::PUSH1 + 1, 0xab, 0xcd, // PUSH2 0xabcd
                op::PUSH1, 3, op::TSTORE, // TSTORE(3, 0xabcd)
                op::PUSH1, 3, op::TLOAD, // [0xabcd]
                op::PUSH0, op::MSTORE, // mem[0..32] = 0xabcd
                op::PUSH1, 32, op::PUSH0, op::KECCAK256, // [hash]
                op::DUP1, // [hash, hash]
                op::PUSH1, 32, op::PUSH0, op::LOG0 + 1, // LOG1(0, 32, hash)
                op::PUSH0, op::MSTORE, // mem[0..32] = hash
                op::PUSH1, 32, op::PUSH0, op::RETURN,
            ],
            ..Default::default()
        },
    );
    let out = execute_tx(
        &s0,
        &env,
        &Transaction {
            sender: alice,
            to: Some(eip1153_contract),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: U256::from_u64(1),
            data: vec![],
        },
        1,
    )
    .unwrap();
    let expected_hash = keccak256(&U256::from_u64(0xabcd).to_be_bytes());
    assert!(out.receipt.success);
    assert_eq!(out.receipt.return_data, expected_hash.0.to_vec());
    assert_eq!(out.receipt.logs.len(), 1);
    assert_eq!(out.receipt.logs[0].topics, vec![expected_hash]);
    assert_eq!(
        out.receipt.logs[0].data,
        U256::from_u64(0xabcd).to_be_bytes().to_vec()
    );

    // D. STATICCALL forbids SSTORE in callee (callee fails -> STATICCALL pushes 0 on stack!)
    let writer = Address::from_u64(0x203);
    s0.set_account(
        writer,
        AccountState {
            code: vec![op::PUSH1, 42, op::PUSH0, op::SSTORE],
            ..Default::default()
        },
    );
    let static_caller = Address::from_u64(0x204);
    s0.set_account(
        static_caller,
        AccountState {
            // STATICCALL(gas=50000, addr=0x203, args=0,0, ret=0,0) -> returns 0 (failed)
            code: vec![
                op::PUSH0, op::PUSH0, op::PUSH0, op::PUSH0,
                op::PUSH1 + 1, 0x02, 0x03, // PUSH2 0x0203
                op::PUSH1 + 1, 0xc3, 0x50, // PUSH2 50000
                op::STATICCALL,
                op::PUSH0, op::MSTORE,
                op::PUSH1, 32, op::PUSH0, op::RETURN,
            ],
            ..Default::default()
        },
    );
    let sc_out = execute_tx(
        &s0,
        &env,
        &Transaction {
            sender: alice,
            to: Some(static_caller),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 150_000,
            gas_price: U256::from_u64(1),
            data: vec![],
        },
        1,
    )
    .unwrap();
    assert!(sc_out.receipt.success);
    assert_eq!(sc_out.receipt.return_data, U256::ZERO.to_be_bytes().to_vec());
    assert!(sc_out.trace.storage_writes.is_empty());

    // E. DELEGATECALL executes `writer` code in `delegator`'s storage context!
    let delegator = Address::from_u64(0x205);
    s0.set_account(
        delegator,
        AccountState {
            code: vec![
                op::PUSH0, op::PUSH0, op::PUSH0, op::PUSH0,
                op::PUSH1 + 1, 0x02, 0x03,
                op::PUSH1 + 1, 0xc3, 0x50,
                op::DELEGATECALL,
                op::PUSH0, op::MSTORE,
                op::PUSH1, 32, op::PUSH0, op::RETURN,
            ],
            ..Default::default()
        },
    );
    let dc_tx = Transaction {
        sender: alice,
        to: Some(delegator),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 150_000,
        gas_price: U256::from_u64(1),
        data: vec![],
    };
    let seq = execute_block_sequential(&s0, &env, std::slice::from_ref(&dc_tx)).unwrap();
    let par = execute_block_parallel(&s0, &env, &[dc_tx], &seq.bal, 2).unwrap();
    assert_eq!(seq.state_root, par.state_root);
    assert_eq!(
        par.final_state.storage(delegator, SlotKey::from_u64(0)),
        U256::from_u64(42)
    );
    assert_eq!(
        par.final_state.storage(writer, SlotKey::from_u64(0)),
        U256::ZERO
    );

    // F. U256 256-bit arithmetic sanity checks (ADDMOD, MULMOD, SDIV, SIGNEXTEND, SAR)
    assert_eq!(
        U256::MAX.addmod(U256::ONE, U256::from_u64(10)),
        U256::from_u64(6) // 2^256 mod 10 == 6
    );
    assert_eq!(
        U256::MAX.mulmod(U256::MAX, U256::from_u64(10)),
        U256::from_u64(5) // (2^256 - 1)^2 mod 10 = 5^2 mod 10 = 5
    );
    assert_eq!(
        U256::signextend(U256::ZERO, U256::from_u64(0x80)),
        U256::ZERO.wrapping_sub(U256::from_u64(128))
    );
    assert_eq!(
        U256::ZERO
            .wrapping_sub(U256::from_u64(10))
            .sdiv(U256::from_u64(3)),
        U256::ZERO.wrapping_sub(U256::from_u64(3))
    );
}

// ============================================================================
// 6. Hardened JSON Parser Tests
// ============================================================================

#[test]
fn strict_json_parser_accepts_valid_and_rejects_malformed() {
    let ok = parse_json(r#"{"scenario":"lifecycle","threads":4,"attack":"none"}"#).unwrap();
    let obj = ok.as_object().unwrap();
    assert_eq!(obj["scenario"].as_str(), Some("lifecycle"));
    assert_eq!(obj["threads"].as_u64(), Some(4));

    assert!(matches!(parse_json("{bad"), Err(JsonError::UnexpectedChar(_, _))));
    assert!(matches!(parse_json(r#"{"a":01}"#), Err(JsonError::InvalidNumber(_))));
    assert!(matches!(parse_json(r#"{"a":1} trailing"#), Err(JsonError::TrailingData(_))));
    assert!(matches!(parse_json(r#"{"a":"\q"}"#), Err(JsonError::InvalidEscape(_))));
}

// ============================================================================
// 7. Randomized Differential Fuzz Test (100 Diverse Multi-Tx Blocks)
// ============================================================================

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn differential_fuzz_100_random_blocks_sequential_vs_parallel_and_tamper_rejection() {
    let mut rng = XorShift64(0xE179_2800_DEAD_BEEF);
    let token = Address::from_u64(0x1000);
    let token_code = token_ledger_bytecode();
    let users: Vec<Address> = (1..=6).map(Address::from_u64).collect();
    let validators: Vec<Address> = (0xA001..=0xA003).map(Address::from_u64).collect();

    for block_idx in 0..100u64 {
        let env = BlockEnv::new(
            22_000_000 + block_idx,
            Address::from_u64(0xFEE),
            10 + (rng.next() % 20),
        );

        let mut s0 = WorldState::new();
        let mut nonces = [0u64; 6];
        for &u in &users {
            s0.set_balance(u, 100_000_000_000u64);
        }
        let mut token_acct = AccountState {
            balance: U256::ZERO,
            nonce: 1,
            code: token_code.clone(),
            storage: Default::default(),
        };
        for slot in 1..=6u64 {
            let bal = (rng.next() % 1_000) + 100;
            token_acct
                .storage
                .insert(SlotKey::from_u64(slot), U256::from_u64(bal));
        }
        s0.set_account(token, token_acct);

        let tx_count = (rng.next() % 14 + 1) as usize;
        let mut txs = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let sender_idx = (rng.next() % 6) as usize;
            let sender = users[sender_idx];
            let nonce = nonces[sender_idx];
            nonces[sender_idx] += 1;
            let gas_price = env.base_fee + U256::from_u64(rng.next() % 30);

            match rng.next() % 4 {
                0 | 1 => {
                    // Contested Token Ledger transfer (some intentionally revert!)
                    let from_slot = (rng.next() % 6) + 1;
                    let to_slot = (rng.next() % 6) + 1;
                    let amount = (rng.next() % 900) + 1;
                    let mut data = Vec::with_capacity(96);
                    data.extend(encode_u256_arg(from_slot));
                    data.extend(encode_u256_arg(to_slot));
                    data.extend(encode_u256_arg(amount));
                    txs.push(Transaction {
                        sender,
                        to: Some(token),
                        value: U256::ZERO,
                        nonce,
                        gas_limit: 200_000,
                        gas_price,
                        data,
                    });
                }
                2 => {
                    // Direct ETH transfer
                    let to = users[(rng.next() % 6) as usize];
                    txs.push(Transaction {
                        sender,
                        to: Some(to),
                        value: U256::from_u64((rng.next() % 50_000) + 1),
                        nonce,
                        gas_limit: 30_000,
                        gas_price,
                        data: vec![],
                    });
                }
                _ => {
                    // Contract CREATE deployment
                    let mini_code = wrap_initcode(&[op::PUSH1, 7, op::PUSH0, op::SSTORE]);
                    txs.push(Transaction {
                        sender,
                        to: None,
                        value: U256::ZERO,
                        nonce,
                        gas_limit: 200_000,
                        gas_price,
                        data: mini_code,
                    });
                }
            }
        }

        let sys_ctx = SystemCallContext {
            block_number: env.number,
            timestamp: env.timestamp + block_idx * 12,
            parent_beacon_block_root: U256::from_u64(rng.next()),
            parent_block_hash: U256::from_u64(rng.next()),
            withdrawals: vec![
                Withdrawal {
                    index: block_idx * 2,
                    validator_index: 1,
                    address: users[(rng.next() % 6) as usize],
                    amount_gwei: (rng.next() % 5000) + 1,
                },
                Withdrawal {
                    index: block_idx * 2 + 1,
                    validator_index: 2,
                    address: validators[(rng.next() % 3) as usize],
                    amount_gwei: (rng.next() % 5000) + 1,
                },
            ],
        };

        let threads = ((block_idx % 8) + 1) as usize;
        let seq = execute_full_block_sequential(&s0, &env, &txs, &sys_ctx)
            .expect("generated valid block must execute sequentially");
        let par = execute_full_block_parallel(
            &s0,
            &env,
            &txs,
            &sys_ctx,
            &seq.bal,
            Some(seq.bal_hash),
            threads,
        )
        .expect("generated valid BAL must pass parallel execution");

        // Differential assertions across EVERY commitment & receipt
        assert_eq!(seq.state_root, par.state_root, "MPT state_root diverged on block {block_idx}");
        assert_eq!(seq.receipts_root, par.receipts_root, "receipts_root diverged on block {block_idx}");
        assert_eq!(seq.receipts, par.receipts, "receipts diverged on block {block_idx}");
        assert_eq!(seq.final_state, par.final_state, "final_state diverged on block {block_idx}");
        assert_eq!(seq.bal_hash, par.bal_hash);
        assert_eq!(seq.ssz_root, par.ssz_root);

        // Canonical RLP round-trip check
        let rlp = encode_bal_rlp(&seq.bal);
        let decoded = decode_bal_rlp(&rlp).expect("RLP round-trip failed");
        assert_eq!(decoded, seq.bal);

        // Every 5th block, mutate a random BAL entry and verify rejection (even without header check!)
        if block_idx % 5 == 0 {
            let mut tampered = seq.bal.clone();
            if let Some(acct) = tampered
                .accounts
                .iter_mut()
                .find(|a| !a.balance_changes.is_empty())
            {
                acct.balance_changes[0].value = acct.balance_changes[0].value + U256::ONE;
                let res = execute_full_block_parallel(
                    &s0,
                    &env,
                    &txs,
                    &sys_ctx,
                    &tampered,
                    None,
                    threads,
                );
                assert!(
                    res.is_err(),
                    "tampered BAL was not rejected on block {block_idx}"
                );
            }
        }
    }
}
