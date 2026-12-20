use parallel_rattle_evm::accesses::{
    change_at, is_strictly_sorted, latest_preceding, latest_preceding_entry, latest_preceding_spec,
};
use parallel_rattle_evm::bal::{
    AccountChanges, BalInvariantError, BlockAccessList, IndexedChange, SlotChanges,
};
use parallel_rattle_evm::evm::op;
use parallel_rattle_evm::plan::{reconstruct_final_state, reconstruct_state_before};
use parallel_rattle_evm::together::{
    encode_u64_arg, execute_block_parallel, execute_block_sequential, ParallelValidationError,
};
use parallel_rattle_evm::types::{AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState};

#[test]
fn accesses_binary_search_matches_linear_spec_exhaustively() {
    // Exhaustively test every subset of indices in 0..8 and every query 0..=9.
    for mask in 0u16..(1 << 8) {
        let mut changes = Vec::new();
        for bit in 0..8u64 {
            if (mask & (1 << bit)) != 0 {
                changes.push(IndexedChange::new(bit, (bit + 1) * 100));
            }
        }
        assert!(is_strictly_sorted(&changes));
        for query in 0..=9u64 {
            let got = latest_preceding_entry(&changes, query);
            let expected = latest_preceding_spec(&changes, query);
            assert_eq!(got, expected, "mask={mask:#b}, query={query}");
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

    // Check every intermediate pre-state t = 1..=txs.len()+1 matches prefix sequential execution!
    for prefix_len in 0..=txs.len() {
        let prefix_seq = execute_block_sequential(&s0, &env, &txs[..prefix_len]);
        let reconstructed = reconstruct_state_before(&s0, &full_seq.bal, (prefix_len + 1) as u64);
        assert_eq!(
            reconstructed, prefix_seq.final_state,
            "reconstructed state before tx {} must equal sequential state after {} txs",
            prefix_len + 1,
            prefix_len
        );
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

    // Simple counter contract: SSTORE(0, SLOAD(0) + calldata[0])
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
        // tx1: deploy counter contract
        Transaction {
            sender: deployer,
            to: None,
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 2,
            data: counter_code,
        },
        // tx2: user1 adds 10 to newly deployed contract! (code dependency on tx1!)
        Transaction {
            sender: user1,
            to: Some(deployed_addr),
            value: 0,
            nonce: 0,
            gas_limit: 100_000,
            gas_price: 2,
            data: encode_u64_arg(10).to_vec(),
        },
        // tx3: user2 adds 32 to newly deployed contract! (storage dependency on tx2!)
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
    assert_eq!(
        par.final_state.storage(deployed_addr, SlotKey::from_u64(0)),
        42
    );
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
    // Contract reads slot 5 and returns it (read-only storage access!)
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

    // 1. Unsorted accounts
    let mut bad_order = seq.bal.clone();
    bad_order.accounts.reverse();
    let err = execute_block_parallel(&s0, &env, &txs, &bad_order, 2).unwrap_err();
    assert!(matches!(
        err,
        ParallelValidationError::InvalidBalOrdering(BalInvariantError::AccountsNotStrictlySorted { .. })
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
        ParallelValidationError::UndeclaredStorageRead { .. }
    ));

    // 3. Phantom write injected into BAL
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

    // 4. Forged balance value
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

    // 5. Duplicate index in change list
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

    // Sanity check helper latest_preceding directly
    assert_eq!(latest_preceding::<u128>(&[], 5), None);
}
