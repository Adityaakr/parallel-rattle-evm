//! Zero-dependency 256-bit unsigned integer (`U256`) for EVM words, balances,
//! storage values, and canonical EIP-7928 RLP/SSZ serialization.
//!
//! Stored as four little-endian `u64` limbs: `limbs[0]` is least significant,
//! `limbs[3]` is most significant.

// Limb loops index several arrays in lockstep; explicit indices read clearer here.
#![allow(clippy::needless_range_loop)]

use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, BitAnd, BitOr, BitXor, Not, Sub};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub const fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub const fn as_u64(&self) -> u64 {
        self.0[0]
    }

    pub const fn as_usize(&self) -> usize {
        self.0[0] as usize
    }

    pub const fn fits_usize(&self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 && (self.0[0] <= usize::MAX as u64)
    }

    pub const fn fits_u64(&self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    pub const fn as_u128(&self) -> u128 {
        (self.0[0] as u128) | ((self.0[1] as u128) << 64)
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let start = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let start = i * 8;
            limbs[i] = u64::from_le_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
        }
        Self(limbs)
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = i * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    /// Parse big-endian slice of at most 32 bytes (left-padded with zeros).
    pub fn from_be_slice(slice: &[u8]) -> Self {
        let mut buf = [0u8; 32];
        let len = slice.len().min(32);
        buf[32 - len..].copy_from_slice(&slice[slice.len() - len..]);
        Self::from_be_bytes(buf)
    }

    /// Minimal canonical big-endian byte representation (empty slice for `0`).
    pub fn to_be_minimal(&self) -> Vec<u8> {
        let be = self.to_be_bytes();
        match be.iter().position(|&b| b != 0) {
            Some(pos) => be[pos..].to_vec(),
            None => Vec::new(),
        }
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
    }

    pub fn set_bit(&mut self, idx: usize) {
        if idx < 256 {
            self.0[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn bits(&self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    pub fn is_negative_signed(&self) -> bool {
        (self.0[3] >> 63) != 0
    }

    pub fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn wrapping_add(self, rhs: Self) -> Self {
        self.overflowing_add(rhs).0
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let (v, ov) = self.overflowing_add(rhs);
        if ov { None } else { Some(v) }
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        self.checked_add(rhs).unwrap_or(Self::MAX)
    }

    pub fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs_i = self.0[i] as u128;
            let rhs_i = (rhs.0[i] as u128) + borrow;
            if lhs_i >= rhs_i {
                out[i] = (lhs_i - rhs_i) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs_i - rhs_i) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    pub fn wrapping_sub(self, rhs: Self) -> Self {
        self.overflowing_sub(rhs).0
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (v, uf) = self.overflowing_sub(rhs);
        if uf { None } else { Some(v) }
    }

    pub fn saturating_sub(self, rhs: Self) -> Self {
        self.checked_sub(rhs).unwrap_or(Self::ZERO)
    }

    pub fn wrapping_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    /// Full 512-bit product `[u64; 8]` (little-endian limbs).
    pub fn full_mul(self, rhs: Self) -> [u64; 8] {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let acc = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = acc as u64;
                carry = acc >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        prod
    }

    pub fn overflowing_mul(self, rhs: Self) -> (Self, bool) {
        let p = self.full_mul(rhs);
        let ov = (p[4] | p[5] | p[6] | p[7]) != 0;
        (Self([p[0], p[1], p[2], p[3]]), ov)
    }

    pub fn wrapping_mul(self, rhs: Self) -> Self {
        self.overflowing_mul(rhs).0
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let (v, ov) = self.overflowing_mul(rhs);
        if ov { None } else { Some(v) }
    }

    pub fn saturating_mul(self, rhs: Self) -> Self {
        self.checked_mul(rhs).unwrap_or(Self::MAX)
    }

    pub fn shl_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in (word_shift..4).rev() {
            let mut val = self.0[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                val |= self.0[i - word_shift - 1] >> (64 - bit_shift);
            }
            out[i] = val;
        }
        Self(out)
    }

    pub fn shr_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in 0..(4 - word_shift) {
            let mut val = self.0[i + word_shift] >> bit_shift;
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                val |= self.0[i + word_shift + 1] << (64 - bit_shift);
            }
            out[i] = val;
        }
        Self(out)
    }

    pub fn sar_bits(self, shift: usize) -> Self {
        let neg = self.is_negative_signed();
        if shift >= 256 {
            return if neg { Self::MAX } else { Self::ZERO };
        }
        let shifted = self.shr_bits(shift);
        if !neg || shift == 0 {
            shifted
        } else {
            let mask = Self::MAX.shl_bits(256 - shift);
            shifted | mask
        }
    }

    /// Unsigned division with remainder: returns `(quotient, remainder)`.
    /// Per EVM spec, dividing by `0` returns `(0, 0)`.
    pub fn div_rem(self, rhs: Self) -> (Self, Self) {
        if rhs.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        if self < rhs {
            return (Self::ZERO, self);
        }
        if self == rhs {
            return (Self::ONE, Self::ZERO);
        }

        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..self.bits()).rev() {
            r = r.shl_bits(1);
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.wrapping_sub(rhs);
                q.set_bit(i);
            }
        }
        (q, r)
    }

    pub fn wrapping_div(self, rhs: Self) -> Self {
        self.div_rem(rhs).0
    }

    pub fn wrapping_rem(self, rhs: Self) -> Self {
        self.div_rem(rhs).1
    }

    /// EVM `SDIV` (signed 256-bit division toward zero).
    pub fn sdiv(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::ZERO;
        }
        let min_i256 = Self([0, 0, 0, 1u64 << 63]);
        if self == min_i256 && rhs == Self::MAX {
            return min_i256;
        }
        let neg_a = self.is_negative_signed();
        let neg_b = rhs.is_negative_signed();
        let abs_a = if neg_a { self.wrapping_neg() } else { self };
        let abs_b = if neg_b { rhs.wrapping_neg() } else { rhs };
        let q = abs_a.wrapping_div(abs_b);
        if neg_a ^ neg_b {
            q.wrapping_neg()
        } else {
            q
        }
    }

    /// EVM `SMOD` (signed 256-bit modulo, sign follows dividend).
    pub fn smod(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::ZERO;
        }
        let neg_a = self.is_negative_signed();
        let neg_b = rhs.is_negative_signed();
        let abs_a = if neg_a { self.wrapping_neg() } else { self };
        let abs_b = if neg_b { rhs.wrapping_neg() } else { rhs };
        let r = abs_a.wrapping_rem(abs_b);
        if neg_a {
            r.wrapping_neg()
        } else {
            r
        }
    }

    /// EVM `SLT` (signed less-than).
    pub fn slt(self, rhs: Self) -> bool {
        match (self.is_negative_signed(), rhs.is_negative_signed()) {
            (true, false) => true,
            (false, true) => false,
            _ => self < rhs,
        }
    }

    /// EVM `SGT` (signed greater-than).
    pub fn sgt(self, rhs: Self) -> bool {
        rhs.slt(self)
    }

    /// EVM `ADDMOD`: `(a + b) % n` with exact 257-bit intermediate sum.
    pub fn addmod(self, b: Self, n: Self) -> Self {
        if n.is_zero() {
            return Self::ZERO;
        }
        let a_mod = self.wrapping_rem(n);
        let b_mod = b.wrapping_rem(n);
        let (sum, ov) = a_mod.overflowing_add(b_mod);
        if ov {
            // (sum + 2^256) % n = (sum + (2^256 - n)) % n
            let wrap = Self::ZERO.wrapping_sub(n);
            sum.wrapping_add(wrap).wrapping_rem(n)
        } else {
            sum.wrapping_rem(n)
        }
    }

    /// EVM `MULMOD`: `(a * b) % n` with exact 512-bit intermediate product.
    pub fn mulmod(self, b: Self, n: Self) -> Self {
        if n.is_zero() {
            return Self::ZERO;
        }
        let prod = self.full_mul(b);
        let mut r = Self::ZERO;
        for limb_idx in (0..8).rev() {
            let limb = prod[limb_idx];
            for bit_idx in (0..64).rev() {
                let (doubled, ov) = r.overflowing_add(r);
                let mut cur = if ov {
                    let wrap = Self::ZERO.wrapping_sub(n);
                    doubled.wrapping_add(wrap).wrapping_rem(n)
                } else if doubled >= n {
                    doubled.wrapping_sub(n)
                } else {
                    doubled
                };
                if ((limb >> bit_idx) & 1) != 0 {
                    cur = cur.addmod(Self::ONE, n);
                }
                r = cur;
            }
        }
        r
    }

    /// EVM `EXP`: `self^exp mod 2^256`.
    pub fn wrapping_pow(mut self, mut exp: Self) -> Self {
        let mut res = Self::ONE;
        while !exp.is_zero() {
            if (exp.0[0] & 1) != 0 {
                res = res.wrapping_mul(self);
            }
            self = self.wrapping_mul(self);
            exp = exp.shr_bits(1);
        }
        res
    }

    /// EVM `SIGNEXTEND(k, x)`.
    pub fn signextend(k: Self, x: Self) -> Self {
        if k >= Self::from_u64(31) {
            return x;
        }
        let bit_idx = (k.as_usize() + 1) * 8 - 1;
        let mask = Self::ONE.shl_bits(bit_idx + 1).wrapping_sub(Self::ONE);
        if x.bit(bit_idx) {
            x | !mask
        } else {
            x & mask
        }
    }

    /// EVM `BYTE(i, x)`: `i`-th most significant byte (0..31), or 0 if `i >= 32`.
    pub fn evm_byte(i: Self, x: Self) -> Self {
        if i >= Self::from_u64(32) {
            return Self::ZERO;
        }
        let bytes = x.to_be_bytes();
        Self::from_u64(bytes[i.as_usize()] as u64)
    }

    /// Decimal string formatting for display/JSON.
    pub fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut tmp = *self;
        let ten = Self::from_u64(10);
        let mut digits = Vec::new();
        while !tmp.is_zero() {
            let (q, r) = tmp.div_rem(ten);
            digits.push((b'0' + (r.as_u64() as u8)) as char);
            tmp = q;
        }
        digits.reverse();
        digits.into_iter().collect()
    }

    pub fn to_hex(&self) -> String {
        let min = self.to_be_minimal();
        if min.is_empty() {
            return "0x0".to_string();
        }
        let mut s = String::from("0x");
        for (i, b) in min.iter().enumerate() {
            if i == 0 {
                s.push_str(&format!("{:x}", b));
            } else {
                s.push_str(&format!("{:02x}", b));
            }
        }
        s
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Add for U256 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        self.wrapping_add(rhs)
    }
}

impl Sub for U256 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self.wrapping_sub(rhs)
    }
}

impl BitAnd for U256 {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }
}

impl BitOr for U256 {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }
}

impl BitXor for U256 {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }
}

impl Not for U256 {
    type Output = Self;
    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
}

impl From<u64> for U256 {
    fn from(v: u64) -> Self {
        Self::from_u64(v)
    }
}

impl From<u128> for U256 {
    fn from(v: u128) -> Self {
        Self::from_u128(v)
    }
}

impl From<usize> for U256 {
    fn from(v: usize) -> Self {
        Self::from_u64(v as u64)
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dec_string())
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dec_string())
    }
}
