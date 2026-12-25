//! SHA-256 as a Boolean circuit, with midstates so that public prefixes and fixed tags
//! cost nothing.
use super::word::*;
use crate::circuit::{Byte, Ckt};

pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub type State = [W32; 8];

pub fn iv() -> State {
    std::array::from_fn(|i| w_public(IV[i]))
}

fn xor3(c: &mut Ckt, a: &W32, b: &W32, d: &W32) -> W32 {
    let t = w_xor(c, a, b);
    w_xor(c, &t, d)
}

/// `ch(e, f, g) = g ^ (e & (f ^ g))`: 32 ANDs.
fn ch(c: &mut Ckt, e: &W32, f: &W32, g: &W32) -> W32 {
    std::array::from_fn(|i| {
        let fg = c.xor(f[i], g[i]);
        let t = c.and(e[i], fg);
        c.xor(g[i], t)
    })
}

/// `maj(a, b, d) = a ^ ((a ^ b) & (a ^ d))`: 32 ANDs.
fn maj(c: &mut Ckt, a: &W32, b: &W32, d: &W32) -> W32 {
    std::array::from_fn(|i| {
        let ab = c.xor(a[i], b[i]);
        let ad = c.xor(a[i], d[i]);
        let t = c.and(ab, ad);
        c.xor(a[i], t)
    })
}

/// One compression of a 64-byte block.
pub fn compress(c: &mut Ckt, h: &State, block: &[Byte]) -> State {
    assert_eq!(block.len(), 64);
    let and0 = c.cost.and;
    let mut w: Vec<W32> = (0..16).map(|t| w_from_be(&block[4 * t..4 * t + 4])).collect();
    for t in 16..64 {
        let s0 = {
            let a = w_rotr(&w[t - 15], 7);
            let b = w_rotr(&w[t - 15], 18);
            let d = w_shr(&w[t - 15], 3);
            xor3(c, &a, &b, &d)
        };
        let s1 = {
            let a = w_rotr(&w[t - 2], 17);
            let b = w_rotr(&w[t - 2], 19);
            let d = w_shr(&w[t - 2], 10);
            xor3(c, &a, &b, &d)
        };
        let x = w_add(c, &w[t - 16], &s0);
        let y = w_add(c, &w[t - 7], &s1);
        w.push(w_add(c, &x, &y));
    }
    let [mut a, mut b, mut cc, mut d, mut e, mut f, mut g, mut hh] = *h;
    for t in 0..64 {
        let s1 = {
            let x = w_rotr(&e, 6);
            let y = w_rotr(&e, 11);
            let z = w_rotr(&e, 25);
            xor3(c, &x, &y, &z)
        };
        let chv = ch(c, &e, &f, &g);
        let kw = w_add(c, &w_public(K[t]), &w[t]);
        let t1 = w_add(c, &hh, &s1);
        let t1 = w_add(c, &t1, &chv);
        let t1 = w_add(c, &t1, &kw);
        let s0 = {
            let x = w_rotr(&a, 2);
            let y = w_rotr(&a, 13);
            let z = w_rotr(&a, 22);
            xor3(c, &x, &y, &z)
        };
        let mj = maj(c, &a, &b, &cc);
        let t2 = w_add(c, &s0, &mj);
        hh = g;
        g = f;
        f = e;
        e = w_add(c, &d, &t1);
        d = cc;
        cc = b;
        b = a;
        a = w_add(c, &t1, &t2);
    }
    let out = [a, b, cc, d, e, f, g, hh];
    let res = std::array::from_fn(|i| w_add(c, &h[i], &out[i]));
    if c.cost.and > and0 {
        c.cost.sha256 += 1;
    }
    res
}

/// A SHA-256 computation in progress: chaining state plus the bytes not yet compressed.
#[derive(Clone)]
pub struct Sha256 {
    pub state: State,
    pub buf: Vec<Byte>,
    pub len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: iv(),
            buf: Vec::new(),
            len: 0,
        }
    }

    /// BIP340-style tagged hash: the state after compressing `SHA256(tag) || SHA256(tag)`.
    /// Its prefix is public, so this costs nothing in the circuit.
    pub fn tagged(c: &mut Ckt, tag: &[u8]) -> Self {
        use sha2::Digest;
        let t = sha2::Sha256::digest(tag);
        let mut h = Self::new();
        let tb: Vec<Byte> = t.iter().chain(t.iter()).map(|&x| Byte::public(x)).collect();
        h.update(c, &tb);
        h
    }

    pub fn update(&mut self, c: &mut Ckt, data: &[Byte]) {
        self.len += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 64 {
            let block: Vec<Byte> = self.buf.drain(..64).collect();
            self.state = compress(c, &self.state, &block);
        }
    }

    pub fn finalize(mut self, c: &mut Ckt) -> [Byte; 32] {
        let bitlen = self.len * 8;
        let mut pad = vec![Byte::public(0x80)];
        while (self.buf.len() + pad.len()) % 64 != 56 {
            pad.push(Byte::public(0));
        }
        pad.extend(bitlen.to_be_bytes().iter().map(|&b| Byte::public(b)));
        let len = self.len;
        self.update(c, &pad);
        self.len = len;
        assert!(self.buf.is_empty());
        let mut out = [Byte::public(0); 32];
        for i in 0..8 {
            out[4 * i..4 * i + 4].copy_from_slice(&w_to_be(&self.state[i]));
        }
        out
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256(c: &mut Ckt, data: &[Byte]) -> [Byte; 32] {
    let mut h = Sha256::new();
    h.update(c, data);
    h.finalize(c)
}
