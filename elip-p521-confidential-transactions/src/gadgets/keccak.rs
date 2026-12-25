//! Keccak-f\[1600\], the cSHAKE128 sponge and KMAC128 (FIPS 202, SP 800-185) as Boolean circuits.
//!
//! A permutation costs 24 rounds of 1600 AND gates (chi) when the state is secret; public parts of
//! the state are free, so absorbing public blocks before any secret one costs nothing.
use crate::circuit::{Bit, Byte, Ckt};

pub type Lane = [Bit; 64];

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation offsets r[x][y].
const R: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn rotl(l: &Lane, r: usize) -> Lane {
    std::array::from_fn(|i| l[(i + 64 - r) % 64])
}

fn lxor(c: &mut Ckt, a: &Lane, b: &Lane) -> Lane {
    std::array::from_fn(|i| c.xor(a[i], b[i]))
}

/// Keccak-f\[1600\] on lanes indexed `x + 5y`.
pub fn keccak_f(c: &mut Ckt, a: &mut [Lane; 25]) {
    for rc in RC {
        // theta
        let mut cx: [Lane; 5] = [[Bit::ZERO; 64]; 5];
        for x in 0..5 {
            let mut t = a[x];
            for y in 1..5 {
                t = lxor(c, &t, &a[x + 5 * y]);
            }
            cx[x] = t;
        }
        for x in 0..5 {
            let r = rotl(&cx[(x + 1) % 5], 1);
            let d = lxor(c, &cx[(x + 4) % 5], &r);
            for y in 0..5 {
                a[x + 5 * y] = lxor(c, &a[x + 5 * y], &d);
            }
        }
        // rho and pi
        let mut b = [[Bit::ZERO; 64]; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(&a[x + 5 * y], R[x][y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = std::array::from_fn(|i| {
                    let nb = c.not(b[(x + 1) % 5 + 5 * y][i]);
                    let t = c.and(nb, b[(x + 2) % 5 + 5 * y][i]);
                    c.xor(b[x + 5 * y][i], t)
                });
            }
        }
        // iota
        for i in 0..64 {
            if (rc >> i) & 1 == 1 {
                a[0][i] = c.not(a[0][i]);
            }
        }
    }
}

pub fn left_encode(x: u64) -> Vec<u8> {
    let b = x.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&v| v == 0).count();
    let mut out = vec![(8 - skip) as u8];
    out.extend_from_slice(&b[skip..]);
    out
}

pub fn right_encode(x: u64) -> Vec<u8> {
    let b = x.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&v| v == 0).count();
    let mut out = b[skip..].to_vec();
    out.push((8 - skip) as u8);
    out
}

pub fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode(8 * s.len() as u64);
    out.extend_from_slice(s);
    out
}

/// `bytepad(X, w)` with the bytes of X given as circuit bytes.
fn bytepad(x: Vec<Byte>, w: usize) -> Vec<Byte> {
    let mut out: Vec<Byte> = left_encode(w as u64).into_iter().map(Byte::public).collect();
    out.extend(x);
    while !out.len().is_multiple_of(w) {
        out.push(Byte::public(0));
    }
    out
}

pub const RATE128: usize = 168;

/// KMAC128(K, X, L, S) of SP 800-185, returning the first `squeeze` of its `out_len` output bytes.
/// Only the permutations needed for those bytes are evaluated.
pub fn kmac128(c: &mut Ckt, key: &[Byte], x: &[Byte], out_len: usize, custom: &[u8], squeeze: usize) -> Vec<Byte> {
    assert!(squeeze <= out_len);
    let mut ns = encode_string(b"KMAC");
    ns.extend(encode_string(custom));
    let mut msg = bytepad(ns.into_iter().map(Byte::public).collect(), RATE128);
    let mut k: Vec<Byte> = left_encode(8 * key.len() as u64)
        .into_iter()
        .map(Byte::public)
        .collect();
    k.extend_from_slice(key);
    msg.extend(bytepad(k, RATE128));
    msg.extend_from_slice(x);
    msg.extend(right_encode(8 * out_len as u64).into_iter().map(Byte::public));
    // cSHAKE padding: domain bits 00, then pad10*1.
    msg.push(Byte::public(0x04));
    while !msg.len().is_multiple_of(RATE128) {
        msg.push(Byte::public(0));
    }
    let last = msg.len() - 1;
    msg[last] = Byte::xor(c, msg[last], Byte::public(0x80));
    let mut st = [[Bit::ZERO; 64]; 25];
    for block in msg.chunks(RATE128) {
        for (k, byte) in block.iter().enumerate() {
            for b in 0..8 {
                let pos = 8 * (k % 8) + b;
                st[k / 8][pos] = c.xor(st[k / 8][pos], byte.0[b]);
            }
        }
        keccak_f(c, &mut st);
    }
    let mut out = Vec::with_capacity(squeeze);
    loop {
        for k in 0..RATE128 {
            if out.len() == squeeze {
                return out;
            }
            out.push(Byte(std::array::from_fn(|b| st[k / 8][8 * (k % 8) + b])));
        }
        if out.len() == squeeze {
            return out;
        }
        keccak_f(c, &mut st);
    }
}

/// Native KMAC128 (tiny-keccak).
pub fn kmac128_native(key: &[u8], x: &[u8], out_len: usize, custom: &[u8]) -> Vec<u8> {
    use tiny_keccak::{Hasher, Kmac};
    let mut h = Kmac::v128(key, custom);
    h.update(x);
    let mut out = vec![0u8; out_len];
    h.finalize(&mut out);
    out
}
