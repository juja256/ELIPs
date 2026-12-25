//! HMAC-SHA256 and the RFC 6979 HMAC-DRBG exactly as `secp256k1-zkp` implements them
//! (`secp256k1_rfc6979_hmac_sha256_*` in `hash_impl.h`).
//!
//! A circuit keeps the two HMAC midstates of the current key, so changing the key costs two
//! compressions and every HMAC of a message of at most 55 bytes costs two more.  This is the
//! cheapest way to evaluate the deployed DRBG; the native code recomputes the midstates on
//! every call, which a circuit does not have to do.
use super::sha256::{Sha256, State, compress, iv};
use crate::circuit::{Byte, Ckt};

#[derive(Clone)]
pub struct HmacKey {
    inner: State,
    outer: State,
}

impl HmacKey {
    /// Midstates of a 32-byte key.
    pub fn new(c: &mut Ckt, key: &[Byte; 32]) -> Self {
        let mut pad = |x: u8| -> Vec<Byte> {
            let mut b: Vec<Byte> = key.iter().map(|k| Byte::xor(c, *k, Byte::public(x))).collect();
            b.resize(64, Byte::public(x));
            b
        };
        let ib = pad(0x36);
        let ob = pad(0x5c);
        HmacKey {
            inner: compress(c, &iv(), &ib),
            outer: compress(c, &iv(), &ob),
        }
    }

    pub fn mac(&self, c: &mut Ckt, msg: &[Byte]) -> [Byte; 32] {
        let mut h = Sha256 {
            state: self.inner,
            buf: Vec::new(),
            len: 64,
        };
        h.update(c, msg);
        let ih = h.finalize(c);
        let mut o = Sha256 {
            state: self.outer,
            buf: Vec::new(),
            len: 64,
        };
        o.update(c, &ih);
        o.finalize(c)
    }
}

/// `secp256k1_rfc6979_hmac_sha256`.
pub struct Rfc6979 {
    k: [Byte; 32],
    v: [Byte; 32],
    key: HmacKey,
    retry: bool,
}

impl Rfc6979 {
    pub fn new(c: &mut Ckt, seed: &[Byte]) -> Self {
        let mut k = [Byte::public(0x00); 32];
        let mut v = [Byte::public(0x01); 32];
        let mut key = HmacKey::new(c, &k);
        for sep in [0x00u8, 0x01] {
            let mut m: Vec<Byte> = v.to_vec();
            m.push(Byte::public(sep));
            m.extend_from_slice(seed);
            k = key.mac(c, &m);
            key = HmacKey::new(c, &k);
            v = key.mac(c, &v);
        }
        Rfc6979 {
            k,
            v,
            key,
            retry: false,
        }
    }

    pub fn generate(&mut self, c: &mut Ckt) -> [Byte; 32] {
        self.generate_n(c, 32).try_into().unwrap()
    }

    /// One `generate` call for `n` bytes.
    pub fn generate_n(&mut self, c: &mut Ckt, n: usize) -> Vec<Byte> {
        if self.retry {
            let mut m: Vec<Byte> = self.v.to_vec();
            m.push(Byte::public(0x00));
            self.k = self.key.mac(c, &m);
            self.key = HmacKey::new(c, &self.k);
            self.v = self.key.mac(c, &self.v);
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            self.v = self.key.mac(c, &self.v);
            let take = (n - out.len()).min(32);
            out.extend_from_slice(&self.v[..take]);
        }
        self.retry = true;
        out
    }

    pub fn k(&self) -> &[Byte; 32] {
        &self.k
    }
}
