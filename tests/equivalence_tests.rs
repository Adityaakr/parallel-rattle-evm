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
use parallel_rattle_evm::evm::{create_address, op, wrap_initcode};
use parallel_rattle_evm::plan::{reconstruct_final_state, reconstruct_state_before};
use parallel_rattle_evm::system_calls::{
    SystemCallContext, Withdrawal, BEACON_ROOTS_ADDRESS, HISTORY_BUFFER_LENGTH,
    HISTORY_STORAGE_ADDRESS,
};
use parallel_rattle_evm::together::{
    encode_u256_arg, execute_block_parallel, execute_block_sequential, execute_full_block_parallel,
    execute_full_block_sequential, BlockExecutionError, ParallelValidationError,
};
use parallel_rattle_evm::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};
use parallel_rattle_evm::u256::U256;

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
fn accesses_binary_search_and_cursor_match_linear_spec_exhaustively() {
    for mask in 0u16..(1 << 8) {
        let mut changes = Vec::new();
        for bit in 0..8u64 {
            if (mask & (1 << bit)) != 0 {
                changes.push(IndexedChange::new(bit, U256::from_u64((bit + 1) * 100)));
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
    let env = BlockEnv::new(1, Address::from_u64(0x99), 5u64);
    let a = Address::from_u64(1);
    let b = Address::from_u64(2);
    let c = Address::from_u64(3);

    let mut s0 = WorldState::new();
    s0.set_balance(a, 10_000_000u64);
    s0.set_balance(b, 10_000_000u64);
    s0.set_balance(c, 10_000_000u64);

    let txs = vec![
        Transaction {
            sender: a,
            to: Some(b),
            value: U256::from_u64(1_000),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(10),
            data: vec![],
        },
        Transaction {
            sender: b,
            to: Some(c),
            value: U256::from_u64(2_500),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(12),
            data: vec![],
        },
        Transaction {
            sender: c,
            to: Some(a),
            value: U256::from_u64(500),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(15),
            data: vec![],
        },
        Transaction {
            sender: a,
            to: Some(c),
            value: U256::from_u64(3_000),
            nonce: 1,
            gas_limit: 21_000,
            gas_price: U256::from_u64(10),
            data: vec![],
        },
    ];

    let full_seq = execute_block_sequential(&s0, &env, &txs).unwrap();

    for prefix_len in 0..=txs.len() {
        let prefix_seq = execute_block_sequential(&s0, &env, &txs[..prefix_len]).unwrap();
        let reconstructed = reconstruct_state_before(&s0, &full_seq.bal, (prefix_len + 1) as u64);
        assert_eq!(reconstructed, prefix_seq.final_state);
        assert_eq!(reconstructed.state_root(), prefix_seq.state_root);
    }

    let final_reconstructed = reconstruct_final_state(&s0, &full_seq.bal, txs.len() as u64);
    assert_eq!(final_reconstructed, full_seq.final_state);
}

#[test]
fn parallel_execution_matches_sequential_with_contract_deploy_and_calls() {
    let env = BlockEnv::new(42, Address::from_u64(0xCAFE), 1u64);
    let deployer = Address::from_u64(10);
    let user1 = Address::from_u64(11);
    let user2 = Address::from_u64(12);

    let mut s0 = WorldState::new();
    s0.set_balance(deployer, 50_000_000u64);
    s0.set_balance(user1, 50_000_000u64);
    s0.set_balance(user2, 50_000_000u64);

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
    let deployed_addr = create_address(deployer, 0);

    let txs = vec![
        Transaction {
            sender: deployer,
            to: None,
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 200_000,
            gas_price: U256::from_u64(2),
            data: counter_init,
        },
        Transaction {
            sender: user1,
            to: Some(deployed_addr),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 150_000,
            gas_price: U256::from_u64(2),
            data: encode_u256_arg(10u64).to_vec(),
        },
        Transaction {
            sender: user2,
            to: Some(deployed_addr),
            value: U256::ZERO,
            nonce: 0,
            gas_limit: 150_000,
            gas_price: U256::from_u64(2),
            data: encode_u256_arg(32u64).to_vec(),
        },
    ];

    let seq = execute_block_sequential(&s0, &env, &txs).unwrap();
    let par = execute_block_parallel(&s0, &env, &txs, &seq.bal, 3)
        .expect("deploy + dependent calls must validate in parallel");

    assert_eq!(seq.receipts, par.receipts);
    assert_eq!(seq.final_state, par.final_state);
    assert_eq!(seq.state_root, par.state_root);
    assert_eq!(seq.receipts_root, par.receipts_root);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);
    assert_eq!(
        par.final_state.storage(deployed_addr, SlotKey::from_u64(0)),
        U256::from_u64(42)
    );

    let rlp = encode_bal_rlp(&seq.bal);
    let decoded = decode_bal_rlp(&rlp).expect("RLP decode must succeed");
    assert_eq!(decoded, seq.bal);
    assert!(verify_bal_hash(&decoded, seq.bal_hash).is_ok());

    let ssz = encode_bal_ssz(&seq.bal);
    assert!(!ssz.is_empty());
    assert_eq!(bal_ssz_hash_tree_root(&decoded), seq.ssz_root);
}

#[test]
fn full_eip7928_lifecycle_index_0_system_calls_and_n_plus_1_withdrawals() {
    let env = BlockEnv::new(22_000_000, Address::from_u64(0xFEE), 10u64);
    let alice = Address::from_u64(1);
    let bob = Address::from_u64(2);
    let validator_a = Address::from_u64(0xA001);

    let mut s0 = WorldState::new();
    s0.set_balance(alice, 50_000_000u64);
    s0.set_balance(bob, 10_000_000u64);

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
                address: validator_a,
                amount_gwei: 16_500,
            },
        ],
    };

    let txs = vec![
        Transaction {
            sender: alice,
            to: Some(bob),
            value: U256::from_u64(5_000),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(20),
            data: vec![],
        },
        Transaction {
            sender: bob,
            to: Some(alice),
            value: U256::from_u64(1_500),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: U256::from_u64(15),
            data: vec![],
        },
    ];

    let seq = execute_full_block_sequential(&s0, &env, &txs, &sys_ctx).unwrap();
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
    assert_eq!(seq.state_root, par.state_root);
    assert_eq!(seq.receipts_root, par.receipts_root);
    assert_eq!(seq.bal_hash, par.bal_hash);
    assert_eq!(seq.ssz_root, par.ssz_root);

    let ts_slot = SlotKey::from_u64(sys_ctx.timestamp % HISTORY_BUFFER_LENGTH);
    let root_slot =
        SlotKey::from_u64((sys_ctx.timestamp % HISTORY_BUFFER_LENGTH) + HISTORY_BUFFER_LENGTH);
    let parent_slot = SlotKey::from_u64((env.number - 1) % HISTORY_BUFFER_LENGTH);
    assert_eq!(
        par.final_state.storage(BEACON_ROOTS_ADDRESS, ts_slot),
        U256::from_u64(sys_ctx.timestamp)
    );
    assert_eq!(
        par.final_state.storage(BEACON_ROOTS_ADDRESS, root_slot),
        sys_ctx.parent_beacon_block_root
    );
    assert_eq!(
        par.final_state.storage(HISTORY_STORAGE_ADDRESS, parent_slot),
        sys_ctx.parent_block_hash
    );

    assert_eq!(
        par.final_state.balance(validator_a),
        U256::from_u128(16_500u128 * 1_000_000_000)
    );
    assert!(par.final_state.balance(alice) > U256::from_u128(32_000u128 * 1_000_000_000));

    let rlp = encode_bal_rlp(&seq.bal);
    let decoded = decode_bal_rlp(&rlp).expect("RLP decode of full lifecycle BAL");
    assert_eq!(decoded, seq.bal);
    assert_eq!(block_access_list_hash(&decoded), seq.bal_hash);

    // Tampered BAL fails Keccak-256 header commitment check
    let mut bad_bal = seq.bal.clone();
    let v_ch = &mut bad_bal
        .accounts
        .iter_mut()
        .find(|a| a.address == validator_a)
        .unwrap()
        .balance_changes[0];
    v_ch.value = v_ch.value + U256::ONE;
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
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::BalHashMismatch { .. })
    ));

    // Bypassing header check still fails execution validation at index n+1
    let err2 =
        execute_full_block_parallel(&s0, &env, &txs, &sys_ctx, &bad_bal, None, 4).unwrap_err();
    assert!(matches!(
        err2,
        BlockExecutionError::Validation(ParallelValidationError::MissingOrMismatchedWrite {
            tx_index: 3,
            field: "balance",
            ..
        })
    ));
}

#[test]
fn rejects_unsorted_bal_forged_write_phantom_write_and_undeclared_read() {
    let env = BlockEnv::new(7, Address::from_u64(0x77), 1u64);
    let alice = Address::from_u64(1);
    let contract = Address::from_u64(2);

    let mut s0 = WorldState::new();
    s0.set_balance(alice, 10_000_000u64);
    let reader_code = vec![
        op::PUSH1, 5, op::SLOAD, op::PUSH0, op::MSTORE, op::PUSH1, 32, op::PUSH0, op::RETURN,
    ];
    let mut c_acct = AccountState {
        balance: U256::ZERO,
        nonce: 1,
        code: reader_code,
        storage: Default::default(),
    };
    c_acct
        .storage
        .insert(SlotKey::from_u64(5), U256::from_u64(777));
    s0.set_account(contract, c_acct);

    let txs = vec![Transaction {
        sender: alice,
        to: Some(contract),
        value: U256::ZERO,
        nonce: 0,
        gas_limit: 50_000,
        gas_price: U256::from_u64(2),
        data: vec![],
    }];

    let seq = execute_block_sequential(&s0, &env, &txs).unwrap();

    // 1. Unsorted accounts
    let mut bad_order = seq.bal.clone();
    bad_order.accounts.reverse();
    let err = execute_block_parallel(&s0, &env, &txs, &bad_order, 2).unwrap_err();
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::InvalidBalOrdering(
            BalInvariantError::AccountsNotStrictlySorted { .. }
        ))
    ));

    // 2. Undeclared storage read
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
        BlockExecutionError::Validation(ParallelValidationError::UndeclaredStorageRead { .. })
    ));

    // 3. Phantom write
    let mut phantom = seq.bal.clone();
    phantom
        .accounts
        .iter_mut()
        .find(|a| a.address == contract)
        .unwrap()
        .storage_changes
        .push(SlotChanges {
            slot: SlotKey::from_u64(99),
            changes: vec![IndexedChange::new(1, U256::from_u64(12345))],
        });
    let err = execute_block_parallel(&s0, &env, &txs, &phantom, 2).unwrap_err();
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::PhantomBalWrite { .. })
    ));

    // 4. Forged balance value
    let mut forged = seq.bal.clone();
    let b_ch = &mut forged
        .accounts
        .iter_mut()
        .find(|a| a.address == alice)
        .unwrap()
        .balance_changes[0];
    b_ch.value = b_ch.value + U256::from_u64(999);
    let err = execute_block_parallel(&s0, &env, &txs, &forged, 2).unwrap_err();
    assert!(matches!(
        err,
        BlockExecutionError::Validation(ParallelValidationError::MissingOrMismatchedWrite {
            field: "balance",
            ..
        })
    ));

    // 5. Duplicate index in change list
    let dup_bal = BlockAccessList::new(vec![AccountChanges {
        address: alice,
        storage_changes: vec![],
        storage_reads: vec![],
        balance_changes: vec![
            IndexedChange::new(1, U256::from_u64(10)),
            IndexedChange::new(1, U256::from_u64(20)),
        ],
        nonce_changes: vec![],
        code_changes: vec![],
    }]);
    assert!(matches!(
        dup_bal.validate_ordering(1),
        Err(BalInvariantError::ChangesNotStrictlySorted { .. })
    ));

    assert_eq!(latest_preceding::<U256>(&[], 5), None);
}

/// EIP-7928: a BAL must list every touched account and the exact post-values, with
/// unique ascending slots and indices. Each forgery is one edit of an honest BAL.
#[test]
fn rejects_forged_storage_dropped_account_duplicate_slot_and_descending_indices() {
    let env = BlockEnv::new(7, Address::from_u64(0x77), 1u64);
    let alice = Address::from_u64(1);
    let writer = Address::from_u64(2);
    let reader = Address::from_u64(3);
    let mut s0 = WorldState::new();
    s0.set_balance(alice, 10_000_000u64);
    let contracts = [
        // sstore(5, sload(5) + 1)
        (
            writer,
            vec![
                op::PUSH1, 5, op::SLOAD, op::PUSH1, 1, op::ADD, op::PUSH1, 5, op::SSTORE, op::STOP,
            ],
        ),
        // sload(5)
        (reader, vec![op::PUSH1, 5, op::SLOAD, op::STOP]),
    ];
    for (address, code) in contracts {
        s0.set_account(
            address,
            AccountState {
                nonce: 1,
                code,
                ..Default::default()
            },
        );
    }
    let txs: Vec<Transaction> = [writer, writer, reader]
        .into_iter()
        .enumerate()
        .map(|(nonce, to)| Transaction {
            sender: alice,
            to: Some(to),
            value: U256::ZERO,
            nonce: nonce as u64,
            gas_limit: 60_000,
            gas_price: U256::from_u64(2),
            data: vec![],
        })
        .collect();
    let honest = execute_block_sequential(&s0, &env, &txs).unwrap().bal;
    execute_block_parallel(&s0, &env, &txs, &honest, 2).expect("honest BAL must pass");

    let reject = |edit: &dyn Fn(&mut BlockAccessList)| {
        let mut bal = honest.clone();
        edit(&mut bal);
        match execute_block_parallel(&s0, &env, &txs, &bal, 2) {
            Err(BlockExecutionError::Validation(e)) => e,
            other => panic!("forged BAL must fail validation, got {other:?}"),
        }
    };
    let writer_slots = |bal: &mut BlockAccessList, edit: &dyn Fn(&mut Vec<SlotChanges>)| {
        let acct = bal.accounts.iter_mut().find(|a| a.address == writer);
        edit(&mut acct.unwrap().storage_changes);
    };

    let err = reject(&|bal| {
        writer_slots(bal, &|slots| slots[0].changes[1].value = U256::from_u64(999));
    });
    assert_eq!(
        err,
        ParallelValidationError::MissingOrMismatchedWrite {
            tx_index: 2,
            address: writer,
            field: "storage",
            slot: Some(SlotKey::from_u64(5)),
        }
    );

    let err = reject(&|bal| bal.accounts.retain(|a| a.address != reader));
    assert_eq!(
        err,
        ParallelValidationError::UndeclaredAccountRead {
            tx_index: 3,
            address: reader,
        }
    );

    let err = reject(&|bal| {
        writer_slots(bal, &|slots| slots.push(slots[0].clone()));
    });
    assert!(matches!(
        err,
        ParallelValidationError::InvalidBalOrdering(
            BalInvariantError::StorageSlotsNotStrictlySorted { .. }
        )
    ));

    let err = reject(&|bal| {
        writer_slots(bal, &|slots| slots[0].changes.reverse());
    });
    assert!(matches!(
        err,
        ParallelValidationError::InvalidBalOrdering(
            BalInvariantError::ChangesNotStrictlySorted { .. }
        )
    ));
}
