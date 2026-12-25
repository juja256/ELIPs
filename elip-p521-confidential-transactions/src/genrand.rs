//! Key expansion of Back-Maxwell range proofs (`secp256k1_rangeproof_genrand`).
//!
//! The range proof itself never changes; only the map from the seed `eta` (the `nonce` argument of
//! `secp256k1_rangeproof_sign`) and the public tail `ser(C) || ser(H) || header` to the prover's
//! free values does.
//!
//! * [`Kind::Rfc6979`]: today's `secp256k1-zkp`.  An RFC 6979 HMAC-SHA256 DRBG; for every ring but
//!   the last it draws one value it discards, then the blinder `sec_i` (redrawing on overflow or
//!   zero), then one pad per position, one `generate` call per value.
//! * [`Kind::Kmac128`]: one KMAC128 call (SP 800-108r1 KDF) with key `eta`, context the public tail,
//!   customization [`KMAC_S`], and a fixed output length.  The output holds the pads of all
//!   positions first, ring by ring, and then the blinders of all rings but the last.  Nothing is
//!   discarded and nothing is redrawn: a value that is not a valid scalar makes signing fail, as an
//!   overflowing pad already does today.
//!
//! On P-521 every value is 66 bytes with the top 7 bits cleared.
use crate::circuit::{Bit, Byte, Ckt, Cost};
use crate::curve::CtCurve;
use crate::gadgets::{hmac_drbg, keccak};
use crate::native;
use elliptic_curve::Field;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rfc6979,
    Kmac128,
}

pub const KMAC_S: &[u8] = b"Liquid/rangeproof/genrand/v1";

/// Output length of the KMAC128 expansion.
pub fn kmac_len(rsizes: &[usize], sb: usize) -> usize {
    let npub: usize = rsizes.iter().sum();
    (npub + rsizes.len() - 1) * sb
}

/// Key material: blinders (the last one is `-sum` of the others, as in `secp256k1-zkp`), the raw
/// pads (masked draws), and the scalars `pad ^ prep` that become the forged responses.
pub struct KeyMaterial<S> {
    pub sec: Vec<S>,
    pub pads: Vec<Vec<u8>>,
    pub s: Vec<S>,
    /// False if some `pad ^ prep` is not a valid nonzero scalar: signing fails.
    pub ok: bool,
}

fn mask<C: CtCurve>(mut v: Vec<u8>) -> Vec<u8> {
    v[0] &= C::TOP_MASK;
    v
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// `prep` is indexed by slot `4 i + j`, as in `secp256k1-zkp`.
pub fn key_material<C: CtCurve>(
    kind: Kind,
    nonce: &[u8; 32],
    tail: &[u8],
    rsizes: &[usize],
    prep: &[Vec<u8>],
) -> Option<KeyMaterial<C::S>> {
    let sb = C::SB;
    let rings = rsizes.len();
    let mut sec = Vec::with_capacity(rings);
    let mut pads = Vec::new();
    let mut s = Vec::new();
    let mut ok = true;
    let mut push_pad = |pad: Vec<u8>, slot: usize, pads: &mut Vec<Vec<u8>>, s: &mut Vec<C::S>| {
        let t = xor(&pad, &prep[slot]);
        match C::scalar_from_be(&t) {
            Some(v) if !bool::from(v.is_zero()) => s.push(v),
            _ => {
                ok = false;
                s.push(C::S::ZERO);
            }
        }
        pads.push(pad);
    };
    match kind {
        Kind::Rfc6979 => {
            let mut seed = nonce.to_vec();
            seed.extend_from_slice(tail);
            let mut rng = native::Rfc6979::new(&seed);
            for i in 0..rings {
                if i + 1 < rings {
                    rng.generate_n(sb);
                    loop {
                        let d = mask::<C>(rng.generate_n(sb));
                        if let Some(v) = C::scalar_from_be(&d)
                            && !bool::from(v.is_zero())
                        {
                            sec.push(v);
                            break;
                        }
                    }
                }
                for j in 0..rsizes[i] {
                    let d = mask::<C>(rng.generate_n(sb));
                    push_pad(d, 4 * i + j, &mut pads, &mut s);
                }
            }
        }
        Kind::Kmac128 => {
            let out = keccak::kmac128_native(nonce, tail, kmac_len(rsizes, sb), KMAC_S);
            let mut off = 0;
            for i in 0..rings {
                for j in 0..rsizes[i] {
                    let d = mask::<C>(out[off..off + sb].to_vec());
                    off += sb;
                    push_pad(d, 4 * i + j, &mut pads, &mut s);
                }
            }
            for _ in 0..rings - 1 {
                let d = mask::<C>(out[off..off + sb].to_vec());
                off += sb;
                let v = C::scalar_from_be(&d)?;
                if bool::from(v.is_zero()) {
                    return None;
                }
                sec.push(v);
            }
        }
    }
    let acc = sec.iter().fold(C::S::ZERO, |a, b| a + b);
    sec.push(-acc);
    Some(KeyMaterial { sec, pads, s, ok })
}

fn mask_bytes(v: &mut [Byte], top_mask: u8) {
    for b in 0..8 {
        if (top_mask >> b) & 1 == 0 {
            v[0].0[b] = Bit::ZERO;
        }
    }
}

/// Key material in a circuit: the pads of every position, `[ring][position]`, and the blinder
/// `x_0` of ring 0, which the nonce check of ring 0 needs.
pub struct KeyCircuit {
    pub pads: Vec<Vec<Vec<Byte>>>,
    pub x0: Vec<Byte>,
}

/// The key material computed in a circuit from a secret seed.  The circuit evaluates only what
/// it needs: with [`Kind::Rfc6979`] the sequential stream up to the last pad (discarded values and
/// blinders included, assuming no value is drawn again), with [`Kind::Kmac128`] the pads and then
/// `x_0`, the first `(npub + 1) * sb` output bytes.
pub fn key_circuit(
    c: &mut Ckt,
    kind: Kind,
    nonce: &[Byte],
    tail: &[u8],
    rsizes: &[usize],
    sb: usize,
    top_mask: u8,
) -> KeyCircuit {
    let rings = rsizes.len();
    assert!(rings >= 2, "ring 0 must not be the last ring");
    let mut pads = Vec::with_capacity(rings);
    let mut x0 = vec![];
    match kind {
        Kind::Rfc6979 => {
            let mut seed = nonce.to_vec();
            seed.extend(c.public_bits(tail));
            let mut rng = hmac_drbg::Rfc6979::new(c, &seed);
            for i in 0..rings {
                if i + 1 < rings {
                    rng.generate_n(c, sb);
                    let mut x = rng.generate_n(c, sb);
                    if i == 0 {
                        mask_bytes(&mut x, top_mask);
                        x0 = x;
                    }
                }
                pads.push(
                    (0..rsizes[i])
                        .map(|_| {
                            let mut d = rng.generate_n(c, sb);
                            mask_bytes(&mut d, top_mask);
                            d
                        })
                        .collect(),
                );
            }
        }
        Kind::Kmac128 => {
            let npub: usize = rsizes.iter().sum();
            let x = c.public_bits(tail);
            let stream = keccak::kmac128(c, nonce, &x, kmac_len(rsizes, sb), KMAC_S, (npub + 1) * sb);
            let mut off = 0;
            for &r in rsizes {
                pads.push(
                    (0..r)
                        .map(|_| {
                            let mut d = stream[off..off + sb].to_vec();
                            off += sb;
                            mask_bytes(&mut d, top_mask);
                            d
                        })
                        .collect(),
                );
            }
            x0 = stream[off..off + sb].to_vec();
            mask_bytes(&mut x0, top_mask);
        }
    }
    KeyCircuit { pads, x0 }
}

/// Layouts of the key-material stream, for cost comparisons.
#[derive(Clone, Copy, Debug)]
pub enum Variant {
    /// Today: RFC 6979, one `generate` per value, discarded values included.
    Rfc6979PerValue,
    /// RFC 6979 with one `generate` call for the whole stream in today's order.
    Rfc6979OneCall,
    /// KMAC128 stream in today's order, discarded values included.
    KmacAsToday,
    /// KMAC128 stream in today's order without the discarded values.
    KmacNoDiscard,
    /// KMAC128 with the pads first: [`Kind::Kmac128`].
    KmacPadsFirst,
}

/// Cost of computing the key material of a proof with `rings` rings of 4 in a circuit: all pads
/// and the blinder `x_0`.
pub fn pads_cost(v: Variant, rings: usize, sb: usize, tail_len: usize) -> Cost {
    let mut c = Ckt::new();
    let nonce = c.secret_bits(&[0x42; 32]);
    let tail = vec![0u8; tail_len];
    let rsizes = vec![4usize; rings];
    let npub = 4 * rings;
    match v {
        Variant::Rfc6979PerValue => {
            key_circuit(&mut c, Kind::Rfc6979, &nonce, &tail, &rsizes, sb, 0xff);
        }
        Variant::Rfc6979OneCall => {
            let mut seed = nonce.clone();
            seed.extend(c.public_bits(&tail));
            let mut rng = hmac_drbg::Rfc6979::new(&mut c, &seed);
            rng.generate_n(&mut c, (npub + 2 * (rings - 1)) * sb);
        }
        Variant::KmacAsToday | Variant::KmacNoDiscard | Variant::KmacPadsFirst => {
            let total = match v {
                Variant::KmacAsToday => (npub + 2 * (rings - 1)) * sb,
                _ => (npub + rings - 1) * sb,
            };
            let need = match v {
                Variant::KmacPadsFirst => (npub + 1) * sb,
                _ => total,
            };
            let x = c.public_bits(&tail);
            keccak::kmac128(&mut c, &nonce, &x, total, KMAC_S, need);
        }
    }
    c.cost
}
