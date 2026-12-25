//! Unsigned integers as little-endian bit vectors.
use crate::circuit::{Bit, Ckt};

pub fn int_public(v: u128, bits: usize) -> Vec<Bit> {
    (0..bits).map(|i| Bit::Pub(i < 128 && (v >> i) & 1 == 1)).collect()
}

pub fn int_val(v: &[Bit]) -> u128 {
    v.iter()
        .enumerate()
        .fold(0u128, |a, (i, b)| a | ((b.val() as u128) << i))
}

/// Addition with the carry kept: the result is one bit longer than the longer input.
pub fn add(c: &mut Ckt, a: &[Bit], b: &[Bit]) -> Vec<Bit> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = Bit::ZERO;
    for i in 0..n {
        let x = *a.get(i).unwrap_or(&Bit::ZERO);
        let y = *b.get(i).unwrap_or(&Bit::ZERO);
        let xy = c.xor(x, y);
        out.push(c.xor(xy, carry));
        let xc = c.xor(x, carry);
        let yc = c.xor(y, carry);
        let t = c.and(xc, yc);
        carry = c.xor(t, carry);
    }
    out.push(carry);
    out
}

/// Asserts `a == b` as integers (free).
pub fn assert_int_eq(c: &mut Ckt, a: &[Bit], b: &[Bit], what: &'static str) {
    let n = a.len().max(b.len());
    for i in 0..n {
        c.assert_eq(*a.get(i).unwrap_or(&Bit::ZERO), *b.get(i).unwrap_or(&Bit::ZERO), what);
    }
}

/// Little-endian bits of the integer whose big-endian bytes are given.
pub fn int_from_be(bytes: &[crate::circuit::Byte]) -> Vec<Bit> {
    bytes.iter().rev().flat_map(|b| b.0).collect()
}

pub fn int_public_big(v: &num_bigint::BigUint, bits: usize) -> Vec<Bit> {
    (0..bits).map(|i| Bit::Pub(v.bit(i as u64))).collect()
}

pub fn int_secret_big(v: &num_bigint::BigUint, bits: usize) -> Vec<Bit> {
    (0..bits).map(|i| Bit::Sec(v.bit(i as u64))).collect()
}

pub fn int_val_big(v: &[Bit]) -> num_bigint::BigUint {
    let mut r = num_bigint::BigUint::default();
    for (i, b) in v.iter().enumerate() {
        if b.val() {
            r.set_bit(i as u64, true);
        }
    }
    r
}

fn shifted(a: &[Bit], k: usize) -> Vec<Bit> {
    let mut v = vec![Bit::ZERO; k];
    v.extend_from_slice(a);
    v
}

/// Product of two integers, schoolbook: every secret bit of `b` costs one row of ANDs and one
/// addition.
pub fn mul(c: &mut Ckt, a: &[Bit], b: &[Bit]) -> Vec<Bit> {
    let mut acc: Vec<Bit> = vec![];
    for (i, &bi) in b.iter().enumerate() {
        if bi == Bit::ZERO {
            continue;
        }
        let row: Vec<Bit> = a.iter().map(|&x| c.and(x, bi)).collect();
        acc = add(c, &acc, &shifted(&row, i));
    }
    acc
}

/// Product with a public constant: one addition per set bit of `k`.
pub fn mul_public(c: &mut Ckt, a: &[Bit], k: &num_bigint::BigUint) -> Vec<Bit> {
    let mut acc: Vec<Bit> = vec![];
    for i in 0..k.bits() {
        if k.bit(i) {
            acc = add(c, &acc, &shifted(a, i as usize));
        }
    }
    acc
}

/// `a * 2^k`.
pub fn shl(a: &[Bit], k: usize) -> Vec<Bit> {
    shifted(a, k)
}
