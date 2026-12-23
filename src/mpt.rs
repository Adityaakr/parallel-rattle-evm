//! Real Ethereum Yellow Paper Merkle Patricia Trie (MPT) state & receipts commitments.
//!
//! Implements Appendix D (Modified Merkle Patricia Tree):
//! - Hex-Prefix (HP) nibble encoding for leaf & extension nodes
//! - 17-element branch nodes + 32-byte embedding threshold
//! - Secure state trie (`keccak256(address) -> rlp([nonce, balance, storage_root, code_hash])`)
//! - Secure storage trie (`keccak256(slot) -> rlp(value)`)
//! - Receipts trie (`rlp(index) -> rlp([status, cumulative_gas, logs_bloom, logs])`), using
//!   the legacy (type-0) receipt encoding, the only transaction type this engine models

use std::collections::BTreeMap;

use crate::crypto::{keccak256, Hash256};
use crate::encoding::{rlp_encode_bytes, rlp_encode_list, rlp_encode_u64, rlp_encode_u256};
use crate::types::{Log, SlotKey, TxReceipt, WorldState};
use crate::u256::U256;

fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b >> 4);
        out.push(b & 0x0f);
    }
    out
}

/// Yellow Paper Appendix C Hex-Prefix compact encoding.
fn hex_prefix_encode(nibbles: &[u8], is_leaf: bool) -> Vec<u8> {
    let flag: u8 = if is_leaf { 2 } else { 0 };
    let odd = nibbles.len() % 2 == 1;
    let mut out = Vec::with_capacity(nibbles.len() / 2 + 1);
    if odd {
        out.push(((flag + 1) << 4) | nibbles[0]);
        for pair in nibbles[1..].chunks_exact(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    } else {
        out.push(flag << 4);
        for pair in nibbles.chunks_exact(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    }
    out
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Recursively encode a subtree rooted at `items` (sorted by nibble slice, unique keys)
/// starting at nibble depth `depth`. Returns the raw RLP bytes of the node.
fn encode_node(items: &[(Vec<u8>, Vec<u8>)], depth: usize) -> Vec<u8> {
    debug_assert!(!items.is_empty());

    // Single item => Leaf node
    if items.len() == 1 {
        let (ref key, ref val) = items[0];
        let hp = hex_prefix_encode(&key[depth..], true);
        let mut payload = Vec::new();
        rlp_encode_bytes(&hp, &mut payload);
        rlp_encode_bytes(val, &mut payload);
        let mut out = Vec::new();
        rlp_encode_list(&payload, &mut out);
        return out;
    }

    // Compute longest common prefix across all items starting from `depth`.
    // Because `items` is sorted lexicographically, the common prefix of ALL items
    // equals the common prefix of the first and last items.
    let first_rem = &items[0].0[depth..];
    let last_rem = &items[items.len() - 1].0[depth..];
    let lcp = common_prefix_len(first_rem, last_rem);

    if lcp > 0 {
        // Extension node pointing to the branch node at `depth + lcp`.
        let hp = hex_prefix_encode(&first_rem[..lcp], false);
        let child_rlp = encode_node(items, depth + lcp);
        let mut payload = Vec::new();
        rlp_encode_bytes(&hp, &mut payload);
        encode_child_ref(&child_rlp, &mut payload);
        let mut out = Vec::new();
        rlp_encode_list(&payload, &mut out);
        return out;
    }

    // Branch node: 16 nibble buckets + optional terminal value at slot 16.
    let mut buckets: [Vec<(Vec<u8>, Vec<u8>)>; 16] = Default::default();
    let mut value_here: Option<&[u8]> = None;

    for (k, v) in items {
        if k.len() == depth {
            value_here = Some(v.as_slice());
        } else {
            let nib = k[depth] as usize;
            buckets[nib].push((k.clone(), v.clone()));
        }
    }

    let mut payload = Vec::new();
    for bucket in &buckets {
        if bucket.is_empty() {
            payload.push(0x80);
        } else {
            let child_rlp = encode_node(bucket, depth + 1);
            encode_child_ref(&child_rlp, &mut payload);
        }
    }
    match value_here {
        Some(v) => rlp_encode_bytes(v, &mut payload),
        None => payload.push(0x80),
    }

    let mut out = Vec::new();
    rlp_encode_list(&payload, &mut out);
    out
}

/// Yellow Paper child reference rule:
/// - If `child_rlp.len() < 32`, embed raw RLP bytes directly.
/// - Otherwise, RLP-encode the 32-byte `keccak256(child_rlp)`.
fn encode_child_ref(child_rlp: &[u8], out: &mut Vec<u8>) {
    if child_rlp.len() < 32 {
        out.extend_from_slice(child_rlp);
    } else {
        let h = keccak256(child_rlp);
        rlp_encode_bytes(&h.0, out);
    }
}

/// Compute the Ethereum Merkle Patricia Trie root for raw `(key, value)` pairs.
/// Duplicate keys take the last value; empty values are treated as absent/deleted.
pub fn mpt_root(entries: &[(Vec<u8>, Vec<u8>)]) -> Hash256 {
    let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in entries {
        if v.is_empty() {
            map.remove(k);
        } else {
            map.insert(k.clone(), v.clone());
        }
    }
    if map.is_empty() {
        return Hash256::EMPTY_TRIE_ROOT;
    }

    let mut nibble_items: Vec<(Vec<u8>, Vec<u8>)> = map
        .into_iter()
        .map(|(k, v)| (bytes_to_nibbles(&k), v))
        .collect();
    nibble_items.sort_by(|a, b| a.0.cmp(&b.0));

    let root_rlp = encode_node(&nibble_items, 0);
    keccak256(&root_rlp)
}

/// Compute a Secure Merkle Patricia Trie root (keys hashed with `keccak256(key)`).
pub fn secure_mpt_root(entries: &[(Vec<u8>, Vec<u8>)]) -> Hash256 {
    let hashed: Vec<(Vec<u8>, Vec<u8>)> = entries
        .iter()
        .map(|(k, v)| (keccak256(k).0.to_vec(), v.clone()))
        .collect();
    mpt_root(&hashed)
}

/// Compute an account's Ethereum storage trie root:
/// `secure_mpt_root(slot_be_32 -> rlp(storage_val))` for all non-zero slots.
pub fn storage_trie_root(storage: &BTreeMap<SlotKey, U256>) -> Hash256 {
    let entries: Vec<(Vec<u8>, Vec<u8>)> = storage
        .iter()
        .filter(|(_, v)| !v.is_zero())
        .map(|(slot, val)| {
            let mut rlp_val = Vec::new();
            rlp_encode_u256(*val, &mut rlp_val);
            (slot.0.to_vec(), rlp_val)
        })
        .collect();
    secure_mpt_root(&entries)
}

/// Compute the full Ethereum Yellow Paper `WorldState` MPT state root:
/// `secure_mpt_root(address_20 -> rlp([nonce, balance, storage_root, code_hash]))`.
pub fn state_trie_root(state: &WorldState) -> Hash256 {
    let mut entries = Vec::new();
    for (addr, acct) in &state.accounts {
        let storage_root = storage_trie_root(&acct.storage);
        let code_hash = if acct.code.is_empty() {
            Hash256::EMPTY_CODE_HASH
        } else {
            keccak256(&acct.code)
        };
        // EIP-161 empty-account omission rule
        if acct.nonce == 0
            && acct.balance.is_zero()
            && code_hash == Hash256::EMPTY_CODE_HASH
            && storage_root == Hash256::EMPTY_TRIE_ROOT
        {
            continue;
        }
        let mut acct_payload = Vec::new();
        rlp_encode_u64(acct.nonce, &mut acct_payload);
        rlp_encode_u256(acct.balance, &mut acct_payload);
        rlp_encode_bytes(&storage_root.0, &mut acct_payload);
        rlp_encode_bytes(&code_hash.0, &mut acct_payload);
        let mut acct_rlp = Vec::new();
        rlp_encode_list(&acct_payload, &mut acct_rlp);

        entries.push((addr.0.to_vec(), acct_rlp));
    }
    secure_mpt_root(&entries)
}

/// Set the three bloom bits for one item (an address or a topic).
///
/// Yellow Paper section 4.4.1, `M3:2048`: take `keccak256(item)`; each of its first three
/// byte pairs gives an 11-bit index `b`; set bit `b` of the 2048-bit filter, counting from
/// the least significant bit of the big-endian 256-byte array.
pub fn bloom_add(bloom: &mut [u8; 256], item: &[u8]) {
    let h = keccak256(item);
    for i in [0usize, 2, 4] {
        let bit = ((usize::from(h.0[i]) << 8) | usize::from(h.0[i + 1])) & 2047;
        bloom[255 - bit / 8] |= 1 << (bit % 8);
    }
}

/// The 256-byte logs bloom of a receipt: every log's address and every topic.
pub fn logs_bloom(logs: &[Log]) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    for log in logs {
        bloom_add(&mut bloom, &log.address.0);
        for topic in &log.topics {
            bloom_add(&mut bloom, &topic.0);
        }
    }
    bloom
}

/// RLP of a log list: `rlp([[address, [topic, ...], data], ...])`.
///
/// `keccak256` of this is the `logs` hash that official Ethereum state tests check.
pub fn encode_logs(logs: &[Log]) -> Vec<u8> {
    let mut logs_payload = Vec::new();
    for log in logs {
        let mut topics_payload = Vec::new();
        for topic in &log.topics {
            rlp_encode_bytes(&topic.0, &mut topics_payload);
        }
        let mut log_fields = Vec::new();
        rlp_encode_bytes(&log.address.0, &mut log_fields);
        rlp_encode_list(&topics_payload, &mut log_fields);
        rlp_encode_bytes(&log.data, &mut log_fields);
        rlp_encode_list(&log_fields, &mut logs_payload);
    }
    let mut out = Vec::new();
    rlp_encode_list(&logs_payload, &mut out);
    out
}

/// RLP of one legacy receipt: `rlp([status, cumulative_gas_used, logs_bloom, logs])`.
pub fn encode_receipt(success: bool, cumulative_gas: u64, logs: &[Log]) -> Vec<u8> {
    let mut rec_fields = Vec::new();
    rlp_encode_u64(u64::from(success), &mut rec_fields);
    rlp_encode_u64(cumulative_gas, &mut rec_fields);
    rlp_encode_bytes(&logs_bloom(logs), &mut rec_fields);
    rec_fields.extend_from_slice(&encode_logs(logs));
    let mut rec_rlp = Vec::new();
    rlp_encode_list(&rec_fields, &mut rec_rlp);
    rec_rlp
}

/// Compute the Ethereum receipts trie root over ordered block receipts:
/// `mpt_root(rlp(i) -> rlp([status, cumulative_gas_used, logs_bloom, logs]))`.
pub fn receipts_trie_root(receipts: &[TxReceipt]) -> Hash256 {
    let mut cumulative_gas: u64 = 0;
    let mut entries = Vec::with_capacity(receipts.len());

    for (i, r) in receipts.iter().enumerate() {
        cumulative_gas = cumulative_gas.saturating_add(r.gas_used);
        let mut key = Vec::new();
        rlp_encode_u64(i as u64, &mut key);
        entries.push((key, encode_receipt(r.success, cumulative_gas, &r.logs)));
    }

    mpt_root(&entries)
}
