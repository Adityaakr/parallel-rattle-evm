use parallel_rattle_evm::accesses::{
    change_at, is_strictly_sorted, latest_preceding, latest_preceding_entry, latest_preceding_spec,
    PrecedingCursor,
};
use parallel_rattle_evm::bal::{
    AccountChanges, BalInvariantError, BlockAccessList, IndexedChange, SlotChanges,
};
use parallel_rattle_evm::crypto::{keccak256, sha256, Hash256};
use parallel_rattle_evm::encoding::{
    bal_ssz_hash_tree_root, block_access_list_hash, decode_bal_rlp, encode_bal_rlp, encode_bal_ssz,
    verify_bal_hash,
};
use parallel_rattle_evm::evm::op;
use parallel_rattle_evm::plan::{reconstruct_final_state, reconstruct_state_before};
use parallel_rattle_evm::system_calls::{
    SystemCallContext, Withdrawal, BEACON_ROOTS_ADDRESS, HISTORY_BUFFER_LENGTH,
    HISTORY_STORAGE_ADDRESS,
};
use parallel_rattle_evm::together::{
    encode_u64_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, ParallelValidationError,
};
use parallel_rattle_evm::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};

#[test]
fn keccak256_and_sha256_match_official_vectors_and_eip7928_empty_bal_hash() {
    assert_eq!(
        keccak256(b"").to_hex(),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        keccak256(b"abc").to_hex(),
        "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    assert_eq!(
        sha256(b"").to_hex(),
        "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256(b"abc").to_hex(),
        "0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Official EIP-7928 empty BAL hash: keccak256(rlp.encode([])) = keccak256([0xc0])
    let empty = BlockAccessList::default();
    let rlp = encode_bal_rlp(&empty);
    assert_eq!(rlp, vec![0xc0]);
    let hash = block_access_list_hash(&empty);
    assert_eq!(hash, Hash256::EMPTY_BAL);
    assert_eq!(
        hash.to_hex(),
        "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
    );
}

#[test]
fn accesses_binary_search_matches_linear_spec_exhaustively() {
    for mask in 0u16..(1 << 8) {
        let mut changes = Vec::new();
        for bit in 0..8u64 {
            if (mask & (1 << bit)) != 0 {
                changes.push(IndexedChange::new(bit, (bit + 1) * 100));
            }
        }
        assert!(is_strictly_sorted(&changes));
        let mut cursor = PrecedingCursor::new(&changes);
        for query in 0..=9u64 {
            let got = latest_preceding_entry(&changes, query);
            let expected = latest_preceding_spec(&changes, query);
            let cursor_got = cursor.next_preceding(query);
            assert_eq!(got, expected, "mask={mask:#b}, query={query}");
            assert_eq!(cursor_got, expected, "cursor mismatch mask={mask:#b}, query={query}");
            if let Some(entry) = got {
                assert!(entry.index < query);
                for other in &changes {
                    if other.index < query {
                        assert!(other.index <= entry.index);
                    }
                }
            } else {
                for other in &changes {
                    assert!(query <= other.index);
                }
            }
        }
        for idx in 0..=9u64 {
            let exact = change_at(&changes, idx);
            let manual = changes.iter().find(|c| c.index == idx).map(|c| &c.value);
            assert_eq!(exact, manual);
        }
    }
}

#[test]
fn plan_reconstructs_exact_intermediate_sequential_states() {
    let env = BlockEnv {
        number: 1,
        coinbase: Address::from_u64(0x99),
        base_fee: 5,
    };
    let a = Address::from_u64(1);
    let b = Address::from_u64(2);
    let c = Address::from_u64(3);

    let mut s0 = WorldState::new();
    s0.set_balance(a, 10_000_000);
    s0.set_balance(b, 10_000_000);
    s0.set_balance(c, 10_000_000);

    let txs = vec![
        Transaction {
            sender: a,
            to: Some(b),
            value: 1_000,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 10,
            data: vec![],
        },
        Transaction {
            sender: b,
            to: Some(c),
            value: 2_500,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 12,
            data: vec![],
        },
        Transaction {
            sender: c,
            to: Some(a),
            value: 500,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 15,
            data: vec![],
        },
        Transaction {
            sender: a,
            to: Some(c),
            value: 3_000,
            nonce: 1,
            gas_limit: 21_000,
            gas_price: 10,
            data: vec![],
        },
    ];

    let full_seq = execute_block_sequential(&s0, &env, &txs);

    for prefix_len in 0..=txs.len() {
        let prefix_seq = execute_block_sequential(&s0, &env, &txs[..prefix_len]);
        let reconstructed = reconstruct_state_before(&s0, &full_seq.bal, (prefix_len + 1) as u64);
        assert_eq!(reconstructed, prefix_seq.final_state);
    }

    let final_reconstructed = reconstruct_final_state(&s0, &full_seq.bal, txs.len() as u64);
    assert_eq!(final_reconstructed, full_seq.final_state);
}

#[test]
fn parallel_execution_matches_sequential_with_contract_deploy_and_calls() {
    let env = BlockEnv {
        number: 42,
        coinbase: Address::from_u64(0xCAFE),
        base_fee: 1,
    };
    let deployer = Address::from_u64(10);
    let user1 = Address::from_u64(11);
    let user2 = Address::from_u64(12);

    let mut s0 = WorldState::new();
    s0.set_balance(deployer, 50_000_000);
    s0.set_balance(user1, 50_000_000);
    s0.set_balance(user2, 50_000_000);

    let counter_code = vec![
        op::PUSH1, 0, op::CALLDATALOAD,
        op::PUSH1, 0, op::SLOAD,
        op::ADD,
        op::DUP1,
        op::PUSH1, 0, op::SSTORE,
        op::RETURN_TOP,
    ];
    let deployed_addr = parallel_rattle_evm::evm::create_address(deployer, 0);

    let txs = vec![
        Transaction {
            sender: deployer,
            to: None,
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 2,
            data: counter_code,
        },
        Transaction {
            sender: user1,
            to: Some(deployed_addr),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 2,
            data: encode_u64_arg(10).to_vec(),
        },
        Transaction {
            sender: user2,
            to: Some(deployed_addr),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 2,
            data: encode_u64_arg(32).to_vec(),
        },
    ];

    let seq = execute_block_sequential(&s0, &env, &txs);
    let par = execute_block_parallel(&s0, &env, &txs, &seq.bal, 3)
        .expect("deploy + dependent calls must validate in parallel");

    assert_eq!(seq.receipts, par.receipts);
    assert_eq!(seq.final_state, par.final_state);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);
    assert_eq!(
        par.final_state.storage(deployed_addr, SlotKey::from_u64(0)),
        42
    );

    // RLP round-trip check on a BAL containing storage, balance, nonce, and code changes
    let rlp = encode_bal_rlp(&seq.bal);
    let decoded = decode_bal_rlp(&rlp).expect("RLP decode must succeed");
    assert_eq!(decoded, seq.bal);
    assert!(verify_bal_hash(&decoded, seq.bal_hash).is_ok());

    // SSZ encoding non-empty & deterministic hash_tree_root
    let ssz = encode_bal_ssz(&seq.bal);
    assert!(!ssz.is_empty());
    assert_eq!(bal_ssz_hash_tree_root(&decoded), seq.ssz_root);
}

#[test]
fn full_eip7928_lifecycle_index_0_system_calls_and_n_plus_1_withdrawals() {
    let env = BlockEnv {
        number: 22_000_000,
        coinbase: Address::from_u64(0xFEE),
        base_fee: 10,
    };
    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let validator_a = Address::from_u64(0xA001);

    let mut s0 = WorldState::new();
    s0.set_balance(alice, 50_000_000);
    s0.set_balance(bob, 10_000_000);

    let sys_ctx = SystemCallContext {
        block_number: env.number,
        timestamp: 1_766_000_012,
        parent_beacon_block_root: 0xDEAD_BEEF_CAFE_BABEu128,
        parent_block_hash: 0x1234_5678_9ABC_DEF0u128,
        withdrawals: vec![
            // Alice both sends a tx at index 1 AND receives a withdrawal at index n+1!
            Withdrawal {
                index: 100,
                validator_index: 42,
                address: alice,
                amount_gwei: 32_000, // 32,000 gwei = 32_000_000_000_000 wei
            },
            Withdrawal {
                index: 101,
                validator_index: 99,
                address: validator_a,
                amount_gwei: 16_500,
            },
        ],
    };

    let txs = vec![
        Transaction {
            sender: alice,
            to: Some(bob),
            value: 5_000,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 20,
            data: vec![],
        },
        Transaction {
            sender: bob,
            to: Some(alice),
            value: 1_500,
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 15,
            data: vec![],
        },
    ];

    let seq = execute_full_block_sequential(&s0, &env, &txs, &sys_ctx);
    let par = execute_full_block_parallel(
        &s0,
        &env,
        &txs,
        &sys_ctx,
        &seq.bal,
        Some(seq.bal_hash),
        4,
    )
    .expect("full 3-phase EIP-7928 block must pass parallel validation");

    assert_eq!(seq.receipts, par.receipts);
    assert_eq!(seq.final_state, par.final_state);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);

    // Verify index 0 pre-exec writes landed in final state
    let ts_slot = SlotKey::from_u64(sys_ctx.timestamp % HISTORY_BUFFER_LENGTH);
    let root_slot = SlotKey::from_u64((sys_ctx.timestamp % HISTORY_BUFFER_LENGTH) + HISTORY_BUFFER_LENGTH);
    let parent_slot = SlotKey::from_u64((env.number - 1) % HISTORY_BUFFER_LENGTH);
    assert_eq!(
        par.final_state.storage(BEACON_ROOTS_ADDRESS, ts_slot),
        sys_ctx.timestamp as u128
    );
    assert_eq!(
        par.final_state.storage(BEACON_ROOTS_ADDRESS, root_slot),
        sys_ctx.parent_beacon_block_root
    );
    assert_eq!(
        par.final_state.storage(HISTORY_STORAGE_ADDRESS, parent_slot),
        sys_ctx.parent_block_hash
    );

    // Verify index n+1 = 3 withdrawal credited validator_a & Alice!
    assert_eq!(
        par.final_state.balance(validator_a),
        16_500u128 * 1_000_000_000
    );
    assert!(par.final_state.balance(alice) > 32_000u128 * 1_000_000_000);

    // RLP round-trip preserves 0..=n+1 indices & Keccak-256 hash
    let rlp = encode_bal_rlp(&seq.bal);
    let decoded = decode_bal_rlp(&rlp).expect("RLP decode of full lifecycle BAL");
    assert_eq!(decoded, seq.bal);
    assert_eq!(block_access_list_hash(&decoded), seq.bal_hash);

    // Tampered BAL fails Keccak-256 header commitment check immediately
    let mut bad_bal = seq.bal.clone();
    bad_bal
        .accounts
        .iter_mut()
        .find(|a| a.address == validator_a)
        .unwrap()
        .balance_changes[0]
        .value += 1;
    let err = execute_full_block_parallel(
        &s0,
        &env,
        &txs,
        &sys_ctx,
        &bad_bal,
        Some(seq.bal_hash),
        4,
    )
    .unwrap_err();
    assert!(matches!(err, ParallelValidationError::BalHashMismatch { .. }));

    // Even if header hash check is skipped, parallel write validation catches the forged withdrawal at index n+1!
    let err2 = execute_full_block_parallel(&s0, &env, &txs, &sys_ctx, &bad_bal, None, 4).unwrap_err();
    assert!(matches!(
        err2,
        ParallelValidationError::MissingOrMismatchedWrite {
            tx_index: 3,
            field: "balance",
            ..
        }
    ));
}

#[test]
fn rejects_unsorted_bal_forged_write_phantom_write_and_undeclared_read() {
    let env = BlockEnv {
        number: 7,
        coinbase: Address::from_u64(0x77),
        base_fee: 1,
    };
    let alice = Address::from_u64(1);
    let contract = Address::from_u64(2);

    let mut s0 = WorldState::new();
    s0.set_balance(alice, 10_000_000);
    let reader_code = vec![op::PUSH1, 5, op::SLOAD, op::RETURN_TOP];
    let mut c_acct = AccountState {
        balance: 0,
        nonce: 1,
        code: reader_code,
        storage: Default::default(),
    };
    c_acct.storage.insert(SlotKey::from_u64(5), 777);
    s0.set_account(contract, c_acct);

    let txs = vec![Transaction {
        sender: alice,
        to: Some(contract),
        value: 0,
        nonce: 0,
        gas_limit: 50_000,
        gas_price: 2,
        data: vec![],
    }];

    let seq = execute_block_sequential(&s0, &env, &txs);

    let mut bad_order = seq.bal.clone();
    bad_order.accounts.reverse();
    let err = execute_block_parallel(&s0, &env, &txs, &bad_order, 2).unwrap_err();
    assert!(matches!(
        err,
        ParallelValidationError::InvalidBalOrdering(BalInvariantError::AccountsNotStrictlySorted { .. })
    ));

    let mut missing_read = seq.bal.clone();
    missing_read
        .accounts
        .iter_mut()
        .find(|a| a.address == contract)
        .unwrap()
        .storage_reads
        .clear();
    let err = execute_block_parallel(&s0, &env, &txs, &missing_read, 2).unwrap_err();
    assert!(matches!(
        err,
        ParallelValidationError::UndeclaredStorageRead { .. }
    ));

    let mut phantom = seq.bal.clone();
    phantom
        .accounts
        .iter_mut()
        .find(|a| a.address == contract)
        .unwrap()
        .storage_changes
        .push(SlotChanges {
            slot: SlotKey::from_u64(99),
            changes: vec![IndexedChange::new(1, 12345)],
        });
    let err = execute_block_parallel(&s0, &env, &txs, &phantom, 2).unwrap_err();
    assert!(matches!(err, ParallelValidationError::PhantomBalWrite { .. }));

    let mut forged = seq.bal.clone();
    forged
        .accounts
        .iter_mut()
        .find(|a| a.address == alice)
        .unwrap()
        .balance_changes[0]
        .value += 999;
    let err = execute_block_parallel(&s0, &env, &txs, &forged, 2).unwrap_err();
    assert!(matches!(
        err,
        ParallelValidationError::MissingOrMismatchedWrite { field: "balance", .. }
    ));

    let dup_bal = BlockAccessList::new(vec![AccountChanges {
        address: alice,
        storage_changes: vec![],
        storage_reads: vec![],
        balance_changes: vec![IndexedChange::new(1, 10), IndexedChange::new(1, 20)],
        nonce_changes: vec![],
        code_changes: vec![],
    }]);
    assert!(matches!(
        dup_bal.validate_ordering(1),
        Err(BalInvariantError::ChangesNotStrictlySorted { .. })
    ));

    assert_eq!(latest_preceding::<u128>(&[], 5), None);
}
