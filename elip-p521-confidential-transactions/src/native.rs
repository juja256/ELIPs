//! Native (non-circuit) reference code used to cross-check the gadgets.
use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// BIP340-style tagged hash.
pub fn tagged_sha256(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let t = sha256(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ib = [0x36u8; 64];
    let mut ob = [0x5cu8; 64];
    for i in 0..32 {
        ib[i] ^= key[i];
        ob[i] ^= key[i];
    }
    let mut h = Sha256::new();
    h.update(ib);
    h.update(msg);
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(ob);
    h.update(inner);
    h.finalize().into()
}

/// `secp256k1_rfc6979_hmac_sha256`.
pub struct Rfc6979 {
    k: [u8; 32],
    v: [u8; 32],
    retry: bool,
}

impl Rfc6979 {
    pub fn new(seed: &[u8]) -> Self {
        let mut k = [0u8; 32];
        let mut v = [1u8; 32];
        for sep in [0u8, 1] {
            let mut m = v.to_vec();
            m.push(sep);
            m.extend_from_slice(seed);
            k = hmac_sha256(&k, &m);
            v = hmac_sha256(&k, &v);
        }
        Rfc6979 { k, v, retry: false }
    }

    pub fn generate(&mut self) -> [u8; 32] {
        self.generate_n(32).try_into().unwrap()
    }

    /// One `generate` call for `n` bytes (`secp256k1_rfc6979_hmac_sha256_generate`).
    pub fn generate_n(&mut self, n: usize) -> Vec<u8> {
        if self.retry {
            let mut m = self.v.to_vec();
            m.push(0);
            self.k = hmac_sha256(&self.k, &m);
            self.v = hmac_sha256(&self.k, &self.v);
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            self.v = hmac_sha256(&self.k, &self.v);
            let take = (n - out.len()).min(32);
            out.extend_from_slice(&self.v[..take]);
        }
        self.retry = true;
        out
    }
}
