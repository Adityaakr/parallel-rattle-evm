//! Strict canonical EIP-7928 RLP & SSZ encoding and `block_access_list_hash` verification.
//!
//! Per EIP-7928:
//! - Execution-layer block headers commit to `block_access_list_hash = keccak256(rlp.encode(bal))`.
//! - `Address` is `bytes20`, `StorageKey`/`StorageValue`/`Balance` are `uint256` (canonical
//!   minimal big-endian in RLP; 32-byte little-endian in SSZ), `Nonce` is `uint64`,
//!   `BlockAccessIndex` is `uint64`, `Bytecode` is `bytes`.
//! - The RLP decoder strictly rejects non-canonical encodings (overlong single bytes
//!   `0x81 <0x80`, overlong length prefixes `< 56`, leading zeros in lengths/integers,
//!   and trailing garbage).
//! - An empty BAL encodes as `[0xc0]` and hashes to
//!   `0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347`.

use crate::bal::{AccountChanges, BlockAccessList, IndexedChange, SlotChanges};
use crate::crypto::{keccak256, sha256_pair, Hash256};
use crate::types::{Address, BlockAccessIndex, SlotKey, Word};
use crate::u256::U256;

// ============================================================================
// Strict Canonical RLP Encoder / Decoder
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RlpError {
    UnexpectedEof,
    TrailingBytes,
    NonCanonicalSingleByte,
    NonCanonicalLength,
    NonCanonicalInteger,
    ExpectedBytes,
    ExpectedList,
    InvalidLength { expected: usize, got: usize },
}

fn rlp_encode_length(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nz..];
        out.push(offset + 55 + len_bytes.len() as u8);
        out.extend_from_slice(len_bytes);
    }
}

pub fn rlp_encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else {
        rlp_encode_length(bytes.len(), 0x80, out);
        out.extend_from_slice(bytes);
    }
}

pub fn rlp_encode_u64(v: u64, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(0x80);
    } else {
        let be = v.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap();
        rlp_encode_bytes(&be[first_nz..], out);
    }
}

pub fn rlp_encode_u256(v: U256, out: &mut Vec<u8>) {
    let min = v.to_be_minimal();
    if min.is_empty() {
        out.push(0x80);
    } else {
        rlp_encode_bytes(&min, out);
    }
}

pub fn rlp_encode_list(payload: &[u8], out: &mut Vec<u8>) {
    rlp_encode_length(payload.len(), 0xc0, out);
    out.extend_from_slice(payload);
}

fn read_be_usize(bytes: &[u8]) -> Result<usize, RlpError> {
    if bytes.is_empty() || bytes[0] == 0 || bytes.len() > std::mem::size_of::<usize>() {
        return Err(RlpError::NonCanonicalLength);
    }
    let mut v: usize = 0;
    for &b in bytes {
        v = (v << 8) | (b as usize);
    }
    Ok(v)
}

/// Check that a header of `hdr_len` bytes followed by `payload_len` bytes fits in
/// `input_len` bytes. A long-form length prefix can claim up to `usize::MAX`
/// bytes, so the sum is computed with `checked_add`: a plain `+` would overflow
/// (a panic in debug builds, and a wrap-around that defeats the bound in release).
fn check_payload_fits(input_len: usize, hdr_len: usize, payload_len: usize) -> Result<(), RlpError> {
    match hdr_len.checked_add(payload_len) {
        Some(end) if end <= input_len => Ok(()),
        _ => Err(RlpError::UnexpectedEof),
    }
}

fn rlp_decode_header(input: &[u8]) -> Result<(bool, usize, usize), RlpError> {
    let &prefix = input.first().ok_or(RlpError::UnexpectedEof)?;
    match prefix {
        0x00..=0x7f => Ok((false, 0, 1)),
        0x80..=0xb7 => {
            let len = (prefix - 0x80) as usize;
            if 1 + len > input.len() {
                return Err(RlpError::UnexpectedEof);
            }
            // Canonical RLP: a single byte < 0x80 must NOT be prefixed with 0x81.
            if len == 1 && input[1] < 0x80 {
                return Err(RlpError::NonCanonicalSingleByte);
            }
            Ok((false, 1, len))
        }
        0xb8..=0xbf => {
            let ll = (prefix - 0xb7) as usize;
            if 1 + ll > input.len() {
                return Err(RlpError::UnexpectedEof);
            }
            let len = read_be_usize(&input[1..1 + ll])?;
            if len < 56 {
                return Err(RlpError::NonCanonicalLength);
            }
            check_payload_fits(input.len(), 1 + ll, len)?;
            Ok((false, 1 + ll, len))
        }
        0xc0..=0xf7 => {
            let len = (prefix - 0xc0) as usize;
            if 1 + len > input.len() {
                return Err(RlpError::UnexpectedEof);
            }
            Ok((true, 1, len))
        }
        0xf8..=0xff => {
            let ll = (prefix - 0xf7) as usize;
            if 1 + ll > input.len() {
                return Err(RlpError::UnexpectedEof);
            }
            let len = read_be_usize(&input[1..1 + ll])?;
            if len < 56 {
                return Err(RlpError::NonCanonicalLength);
            }
            check_payload_fits(input.len(), 1 + ll, len)?;
            Ok((true, 1 + ll, len))
        }
    }
}

fn rlp_take_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], RlpError> {
    let (is_list, hdr_len, payload_len) = rlp_decode_header(input)?;
    if is_list {
        return Err(RlpError::ExpectedBytes);
    }
    let slice = &input[hdr_len..hdr_len + payload_len];
    *input = &input[hdr_len + payload_len..];
    Ok(slice)
}

fn rlp_take_list<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], RlpError> {
    let (is_list, hdr_len, payload_len) = rlp_decode_header(input)?;
    if !is_list {
        return Err(RlpError::ExpectedList);
    }
    let slice = &input[hdr_len..hdr_len + payload_len];
    *input = &input[hdr_len + payload_len..];
    Ok(slice)
}

fn rlp_take_u64(input: &mut &[u8]) -> Result<u64, RlpError> {
    let b = rlp_take_bytes(input)?;
    if b.is_empty() {
        return Ok(0);
    }
    if b[0] == 0 || b.len() > 8 {
        return Err(RlpError::NonCanonicalInteger);
    }
    let mut v = 0u64;
    for &byte in b {
        v = (v << 8) | (byte as u64);
    }
    Ok(v)
}

fn rlp_take_u256(input: &mut &[u8]) -> Result<U256, RlpError> {
    let b = rlp_take_bytes(input)?;
    if b.is_empty() {
        return Ok(U256::ZERO);
    }
    if b[0] == 0 || b.len() > 32 {
        return Err(RlpError::NonCanonicalInteger);
    }
    Ok(U256::from_be_slice(b))
}

/// Encode an EIP-7928 `BlockAccessList` into canonical RLP bytes.
///
/// Per EIP-7928:
/// - `Address` is `bytes20` (fixed 20 bytes)
/// - `StorageKey`, `StorageValue`, `Balance` are canonical RLP `uint256`
/// - `BlockAccessIndex`, `Nonce` are canonical RLP `uint64`
/// - `Bytecode` is raw RLP `bytes`
pub fn encode_bal_rlp(bal: &BlockAccessList) -> Vec<u8> {
    let mut accounts_payload = Vec::new();
    for acct in &bal.accounts {
        let mut acct_payload = Vec::new();

        // 1. address (bytes20)
        rlp_encode_bytes(&acct.address.0, &mut acct_payload);

        // 2. storage_changes: [[slot_uint256, [[block_access_index, new_value_uint256], ...]], ...]
        let mut sc_list_payload = Vec::new();
        for sc in &acct.storage_changes {
            let mut slot_entry = Vec::new();
            rlp_encode_u256(sc.slot.to_u256(), &mut slot_entry);
            let mut changes_payload = Vec::new();
            for ch in &sc.changes {
                let mut pair = Vec::new();
                rlp_encode_u64(ch.index, &mut pair);
                rlp_encode_u256(ch.value, &mut pair);
                rlp_encode_list(&pair, &mut changes_payload);
            }
            rlp_encode_list(&changes_payload, &mut slot_entry);
            rlp_encode_list(&slot_entry, &mut sc_list_payload);
        }
        rlp_encode_list(&sc_list_payload, &mut acct_payload);

        // 3. storage_reads: [slot_uint256, ...]
        let mut sr_payload = Vec::new();
        for slot in &acct.storage_reads {
            rlp_encode_u256(slot.to_u256(), &mut sr_payload);
        }
        rlp_encode_list(&sr_payload, &mut acct_payload);

        // 4. balance_changes: [[block_access_index, post_balance_uint256], ...]
        let mut bc_payload = Vec::new();
        for ch in &acct.balance_changes {
            let mut pair = Vec::new();
            rlp_encode_u64(ch.index, &mut pair);
            rlp_encode_u256(ch.value, &mut pair);
            rlp_encode_list(&pair, &mut bc_payload);
        }
        rlp_encode_list(&bc_payload, &mut acct_payload);

        // 5. nonce_changes: [[block_access_index, new_nonce_uint64], ...]
        let mut nc_payload = Vec::new();
        for ch in &acct.nonce_changes {
            let mut pair = Vec::new();
            rlp_encode_u64(ch.index, &mut pair);
            rlp_encode_u64(ch.value, &mut pair);
            rlp_encode_list(&pair, &mut nc_payload);
        }
        rlp_encode_list(&nc_payload, &mut acct_payload);

        // 6. code_changes: [[block_access_index, new_code_bytes], ...]
        let mut cc_payload = Vec::new();
        for ch in &acct.code_changes {
            let mut pair = Vec::new();
            rlp_encode_u64(ch.index, &mut pair);
            rlp_encode_bytes(&ch.value, &mut pair);
            rlp_encode_list(&pair, &mut cc_payload);
        }
        rlp_encode_list(&cc_payload, &mut acct_payload);

        rlp_encode_list(&acct_payload, &mut accounts_payload);
    }

    let mut out = Vec::new();
    rlp_encode_list(&accounts_payload, &mut out);
    out
}

/// Strictly decode canonical EIP-7928 RLP bytes back into a `BlockAccessList`.
pub fn decode_bal_rlp(bytes: &[u8]) -> Result<BlockAccessList, RlpError> {
    let mut cursor = bytes;
    let mut accounts_slice = rlp_take_list(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(RlpError::TrailingBytes);
    }

    let mut accounts = Vec::new();
    while !accounts_slice.is_empty() {
        let mut acct_slice = rlp_take_list(&mut accounts_slice)?;

        let addr_bytes = rlp_take_bytes(&mut acct_slice)?;
        if addr_bytes.len() != 20 {
            return Err(RlpError::InvalidLength {
                expected: 20,
                got: addr_bytes.len(),
            });
        }
        let mut addr = [0u8; 20];
        addr.copy_from_slice(addr_bytes);

        // storage_changes
        let mut sc_list = rlp_take_list(&mut acct_slice)?;
        let mut storage_changes = Vec::new();
        while !sc_list.is_empty() {
            let mut sc_entry = rlp_take_list(&mut sc_list)?;
            let slot = SlotKey::from_u256(rlp_take_u256(&mut sc_entry)?);

            let mut changes_list = rlp_take_list(&mut sc_entry)?;
            if !sc_entry.is_empty() {
                return Err(RlpError::TrailingBytes);
            }
            let mut changes = Vec::new();
            while !changes_list.is_empty() {
                let mut pair = rlp_take_list(&mut changes_list)?;
                let index = rlp_take_u64(&mut pair)?;
                let value = rlp_take_u256(&mut pair)?;
                if !pair.is_empty() {
                    return Err(RlpError::TrailingBytes);
                }
                changes.push(IndexedChange::new(index, value));
            }
            storage_changes.push(SlotChanges { slot, changes });
        }

        // storage_reads
        let mut sr_list = rlp_take_list(&mut acct_slice)?;
        let mut storage_reads = Vec::new();
        while !sr_list.is_empty() {
            let slot = SlotKey::from_u256(rlp_take_u256(&mut sr_list)?);
            storage_reads.push(slot);
        }

        // balance_changes
        let mut bc_list = rlp_take_list(&mut acct_slice)?;
        let mut balance_changes = Vec::new();
        while !bc_list.is_empty() {
            let mut pair = rlp_take_list(&mut bc_list)?;
            let index = rlp_take_u64(&mut pair)?;
            let value = rlp_take_u256(&mut pair)?;
            if !pair.is_empty() {
                return Err(RlpError::TrailingBytes);
            }
            balance_changes.push(IndexedChange::new(index, value));
        }

        // nonce_changes
        let mut nc_list = rlp_take_list(&mut acct_slice)?;
        let mut nonce_changes = Vec::new();
        while !nc_list.is_empty() {
            let mut pair = rlp_take_list(&mut nc_list)?;
            let index = rlp_take_u64(&mut pair)?;
            let value = rlp_take_u64(&mut pair)?;
            if !pair.is_empty() {
                return Err(RlpError::TrailingBytes);
            }
            nonce_changes.push(IndexedChange::new(index, value));
        }

        // code_changes
        let mut cc_list = rlp_take_list(&mut acct_slice)?;
        let mut code_changes = Vec::new();
        while !cc_list.is_empty() {
            let mut pair = rlp_take_list(&mut cc_list)?;
            let index = rlp_take_u64(&mut pair)?;
            let value = rlp_take_bytes(&mut pair)?.to_vec();
            if !pair.is_empty() {
                return Err(RlpError::TrailingBytes);
            }
            code_changes.push(IndexedChange::new(index, value));
        }

        if !acct_slice.is_empty() {
            return Err(RlpError::TrailingBytes);
        }

        accounts.push(AccountChanges {
            address: Address(addr),
            storage_changes,
            storage_reads,
            balance_changes,
            nonce_changes,
            code_changes,
        });
    }

    Ok(BlockAccessList { accounts })
}

/// Compute the EIP-7928 `block_access_list_hash = keccak256(rlp.encode(bal))`.
pub fn block_access_list_hash(bal: &BlockAccessList) -> Hash256 {
    keccak256(&encode_bal_rlp(bal))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalHashMismatch {
    pub expected: Hash256,
    pub computed: Hash256,
}

/// Verify that `bal` matches the block header's `block_access_list_hash`.
pub fn verify_bal_hash(bal: &BlockAccessList, expected: Hash256) -> Result<Hash256, BalHashMismatch> {
    let computed = block_access_list_hash(bal);
    if computed == expected {
        Ok(computed)
    } else {
        Err(BalHashMismatch { expected, computed })
    }
}

// ============================================================================
// Canonical SSZ Serialization & SHA-256 `hash_tree_root` Merkleization
// (Full 32-byte little-endian `uint256` for StorageKey, StorageValue, Balance)
// ============================================================================

fn ssz_encode_var_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = (items.len() * 4) as u32;
    for item in items {
        out.extend_from_slice(&offset.to_le_bytes());
        offset = offset.wrapping_add(item.len() as u32);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn ssz_encode_slot_changes(sc: &SlotChanges) -> Vec<u8> {
    // Fixed part: slot (uint256 LE, 32 bytes) + offset to changes list (4 bytes)
    let mut out = Vec::with_capacity(36 + sc.changes.len() * 40);
    out.extend_from_slice(&sc.slot.to_u256().to_le_bytes());
    out.extend_from_slice(&36u32.to_le_bytes());
    for ch in &sc.changes {
        out.extend_from_slice(&ch.index.to_le_bytes());
        out.extend_from_slice(&ch.value.to_le_bytes());
    }
    out
}

fn ssz_encode_code_change(ch: &IndexedChange<Vec<u8>>) -> Vec<u8> {
    // Fixed part: block_access_index (8 bytes) + offset to code bytes (4 bytes)
    let mut out = Vec::with_capacity(12 + ch.value.len());
    out.extend_from_slice(&ch.index.to_le_bytes());
    out.extend_from_slice(&12u32.to_le_bytes());
    out.extend_from_slice(&ch.value);
    out
}

fn ssz_encode_account_changes(acct: &AccountChanges) -> Vec<u8> {
    // Fixed part: address (20) + 5 x 4-byte offsets = 40 bytes
    let sc_items: Vec<Vec<u8>> = acct.storage_changes.iter().map(ssz_encode_slot_changes).collect();
    let sc_bytes = ssz_encode_var_list(&sc_items);

    let mut sr_bytes = Vec::with_capacity(acct.storage_reads.len() * 32);
    for slot in &acct.storage_reads {
        sr_bytes.extend_from_slice(&slot.to_u256().to_le_bytes());
    }

    let mut bc_bytes = Vec::with_capacity(acct.balance_changes.len() * 40);
    for ch in &acct.balance_changes {
        bc_bytes.extend_from_slice(&ch.index.to_le_bytes());
        bc_bytes.extend_from_slice(&ch.value.to_le_bytes());
    }

    let mut nc_bytes = Vec::with_capacity(acct.nonce_changes.len() * 16);
    for ch in &acct.nonce_changes {
        nc_bytes.extend_from_slice(&ch.index.to_le_bytes());
        nc_bytes.extend_from_slice(&ch.value.to_le_bytes());
    }

    let cc_items: Vec<Vec<u8>> = acct.code_changes.iter().map(ssz_encode_code_change).collect();
    let cc_bytes = ssz_encode_var_list(&cc_items);

    let mut out = Vec::new();
    out.extend_from_slice(&acct.address.0);

    let mut off = 40u32;
    for part in [&sc_bytes, &sr_bytes, &bc_bytes, &nc_bytes, &cc_bytes] {
        out.extend_from_slice(&off.to_le_bytes());
        off = off.wrapping_add(part.len() as u32);
    }
    out.extend_from_slice(&sc_bytes);
    out.extend_from_slice(&sr_bytes);
    out.extend_from_slice(&bc_bytes);
    out.extend_from_slice(&nc_bytes);
    out.extend_from_slice(&cc_bytes);
    out
}

/// Encode an EIP-7928 `BlockAccessList` in canonical SSZ format (full 256-bit words).
pub fn encode_bal_ssz(bal: &BlockAccessList) -> Vec<u8> {
    let items: Vec<Vec<u8>> = bal.accounts.iter().map(ssz_encode_account_changes).collect();
    ssz_encode_var_list(&items)
}

fn ssz_chunk_bytes(bytes: &[u8]) -> Vec<Hash256> {
    if bytes.is_empty() {
        return vec![Hash256::ZERO];
    }
    let mut chunks = Vec::with_capacity(bytes.len().div_ceil(32));
    for slice in bytes.chunks(32) {
        let mut c = [0u8; 32];
        c[..slice.len()].copy_from_slice(slice);
        chunks.push(Hash256(c));
    }
    chunks
}

fn ssz_merkleize(mut chunks: Vec<Hash256>) -> Hash256 {
    if chunks.is_empty() {
        return Hash256::ZERO;
    }
    let target = chunks.len().next_power_of_two();
    chunks.resize(target, Hash256::ZERO);
    while chunks.len() > 1 {
        let mut next = Vec::with_capacity(chunks.len() / 2);
        for pair in chunks.chunks_exact(2) {
            next.push(sha256_pair(pair[0], pair[1]));
        }
        chunks = next;
    }
    chunks[0]
}

fn ssz_mix_in_length(root: Hash256, len: usize) -> Hash256 {
    let mut len_chunk = [0u8; 32];
    len_chunk[..8].copy_from_slice(&(len as u64).to_le_bytes());
    sha256_pair(root, Hash256(len_chunk))
}

fn ssz_u64_chunk(v: BlockAccessIndex) -> Hash256 {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&v.to_le_bytes());
    Hash256(c)
}

fn ssz_u256_chunk(v: Word) -> Hash256 {
    Hash256(v.to_le_bytes())
}

/// Compute the SSZ SHA-256 `hash_tree_root` of an EIP-7928 `BlockAccessList`.
pub fn bal_ssz_hash_tree_root(bal: &BlockAccessList) -> Hash256 {
    let acct_roots: Vec<Hash256> = bal
        .accounts
        .iter()
        .map(|acct| {
            let mut addr_chunk = [0u8; 32];
            addr_chunk[..20].copy_from_slice(&acct.address.0);

            let sc_roots: Vec<Hash256> = acct
                .storage_changes
                .iter()
                .map(|sc| {
                    let ch_roots: Vec<Hash256> = sc
                        .changes
                        .iter()
                        .map(|c| sha256_pair(ssz_u64_chunk(c.index), ssz_u256_chunk(c.value)))
                        .collect();
                    let ch_list_root = ssz_mix_in_length(ssz_merkleize(ch_roots), sc.changes.len());
                    sha256_pair(ssz_u256_chunk(sc.slot.to_u256()), ch_list_root)
                })
                .collect();
            let sc_list_root =
                ssz_mix_in_length(ssz_merkleize(sc_roots), acct.storage_changes.len());

            let sr_chunks: Vec<Hash256> = acct
                .storage_reads
                .iter()
                .map(|s| ssz_u256_chunk(s.to_u256()))
                .collect();
            let sr_list_root =
                ssz_mix_in_length(ssz_merkleize(sr_chunks), acct.storage_reads.len());

            let bc_roots: Vec<Hash256> = acct
                .balance_changes
                .iter()
                .map(|c| sha256_pair(ssz_u64_chunk(c.index), ssz_u256_chunk(c.value)))
                .collect();
            let bc_list_root =
                ssz_mix_in_length(ssz_merkleize(bc_roots), acct.balance_changes.len());

            let nc_roots: Vec<Hash256> = acct
                .nonce_changes
                .iter()
                .map(|c| sha256_pair(ssz_u64_chunk(c.index), ssz_u64_chunk(c.value)))
                .collect();
            let nc_list_root =
                ssz_mix_in_length(ssz_merkleize(nc_roots), acct.nonce_changes.len());

            let cc_roots: Vec<Hash256> = acct
                .code_changes
                .iter()
                .map(|c| {
                    let code_root =
                        ssz_mix_in_length(ssz_merkleize(ssz_chunk_bytes(&c.value)), c.value.len());
                    sha256_pair(ssz_u64_chunk(c.index), code_root)
                })
                .collect();
            let cc_list_root =
                ssz_mix_in_length(ssz_merkleize(cc_roots), acct.code_changes.len());

            ssz_merkleize(vec![
                Hash256(addr_chunk),
                sc_list_root,
                sr_list_root,
                bc_list_root,
                nc_list_root,
                cc_list_root,
            ])
        })
        .collect();

    ssz_mix_in_length(ssz_merkleize(acct_roots), bal.accounts.len())
}
