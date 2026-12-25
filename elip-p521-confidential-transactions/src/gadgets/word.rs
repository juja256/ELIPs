//! 32-bit words.  Bit 0 is the least significant bit.
use crate::circuit::{Bit, Byte, Ckt};

pub type W32 = [Bit; 32];

pub fn w_public(v: u32) -> W32 {
    std::array::from_fn(|i| Bit::Pub((v >> i) & 1 == 1))
}

pub fn w_val(w: &W32) -> u32 {
    w.iter().enumerate().fold(0, |a, (i, b)| a | ((b.val() as u32) << i))
}

pub fn w_xor(c: &mut Ckt, a: &W32, b: &W32) -> W32 {
    std::array::from_fn(|i| c.xor(a[i], b[i]))
}

pub fn w_rotr(a: &W32, n: usize) -> W32 {
    std::array::from_fn(|i| a[(i + n) % 32])
}

pub fn w_shr(a: &W32, n: usize) -> W32 {
    std::array::from_fn(|i| if i + n < 32 { a[i + n] } else { Bit::ZERO })
}

/// Addition modulo 2^32 with a ripple-carry adder: one AND per bit, 31 in total, since the
/// final carry is dropped.  Uses `carry' = ((a ^ c) & (b ^ c)) ^ c`.
pub fn w_add(c: &mut Ckt, a: &W32, b: &W32) -> W32 {
    let mut out = [Bit::ZERO; 32];
    let mut carry = Bit::ZERO;
    for i in 0..32 {
        let ab = c.xor(a[i], b[i]);
        out[i] = c.xor(ab, carry);
        if i < 31 {
            let ac = c.xor(a[i], carry);
            let bc = c.xor(b[i], carry);
            let t = c.and(ac, bc);
            carry = c.xor(t, carry);
        }
    }
    out
}

/// Big-endian bytes to a word.
pub fn w_from_be(b: &[Byte]) -> W32 {
    std::array::from_fn(|i| {
        let byte = 3 - i / 8;
        b[byte].0[i % 8]
    })
}

pub fn w_to_be(w: &W32) -> [Byte; 4] {
    std::array::from_fn(|byte| Byte(std::array::from_fn(|bit| w[(3 - byte) * 8 + bit])))
}
