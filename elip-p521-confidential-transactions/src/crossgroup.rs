//! Pre-quantum bridge: a cross-group Sigma protocol with aborts (Chase, Orrù, Perrin,
//! Zaverucha, ePrint 2022/1593; the `zkp` crate's `Pi_cross`) proving that a secp256k1
//! commitment `C1 = v H1 + r1 G1` and a P-521 commitment `C2 = v H2 + r2 G2` hide the same
//! integer `v < 2^64`.
//!
//! The bound on `v` comes for free: every confidential secp256k1 output already carries a
//! range proof showing `v < 2^64`, and the new P-521 output carries its own.  The shared
//! response `sigma_v` is an integer below `2^(Bx + Bc + Bf) = 2^248 < min(n1, n2)`, so it never
//! wraps in either group, which is what makes the two openings agree.
//!
//! Soundness rests on the discrete logarithm problem in **both** groups, so the bridge is only
//! sound while secp256k1 is: it must close at the switch.
//!
//! The module also has the asset counterpart, a ring (AOS) proof that `C_A1` and `C_A2` are
//! blinded generators of the same asset out of a public candidate set.
//!
//! Both challenges are BIP340-style tagged SHA-256 hashes (tags `CT-P521/cross-value` and
//! `CT-P521/cross-asset`) that start with the spent outpoint (32-byte txid, 4-byte little-endian
//! index) and take points in compressed SEC1 form (33 bytes on secp256k1, 67 on P-521).
use crate::curve::CtCurve;
use crypto_bigint::U256;
use elliptic_curve::Field;
use elliptic_curve::ff::PrimeField;
use elliptic_curve::ops::Reduce;
use elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha256};

pub const BX: u32 = 64;
pub const BC: u32 = 128;
pub const BF: u32 = 56;

pub type P1 = k256::ProjectivePoint;
pub type S1 = k256::Scalar;
pub type P2 = p521::ProjectivePoint;
pub type S2 = p521::Scalar;

/// BIP340-style tagged SHA-256: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
fn tagged(tag: &[u8]) -> Sha256 {
    let t = Sha256::digest(tag);
    Sha256::new().chain_update(t).chain_update(t)
}

pub fn ser1(p: &P1) -> [u8; 33] {
    p.to_affine().to_sec1_point(true).as_bytes().try_into().unwrap()
}

pub fn ser2(p: &P2) -> Vec<u8> {
    crate::curve::P521::ser_compressed(p)
}

fn s1_from_u256(x: &U256) -> S1 {
    let b = x.to_be_bytes();
    let fb = k256::FieldBytes::try_from(b.as_slice()).unwrap();
    Option::from(S1::from_repr(fb)).expect("below n1")
}

fn s2_from_u256(x: &U256) -> S2 {
    let mut b = [0u8; 66];
    b[34..].copy_from_slice(x.to_be_bytes().as_slice());
    crate::curve::P521::scalar_from_be(&b).expect("below n2")
}

/// Liquid's asset generator on `secp256k1`.
pub fn asset_generator1(asset: &[u8; 32]) -> P1 {
    crate::curve::Secp::asset_generator(asset)
}

/// The asset generator of the ELIP draft on P-521.
pub fn asset_generator2(asset: &[u8; 32]) -> P2 {
    crate::curve::P521::asset_generator(asset)
}

/// Statement: `C1 = v H1 + r1 G1` on secp256k1 and `C2 = v H2 + r2 G2` on P-521.
pub struct CrossStatement {
    /// The spent outpoint: txid, then the output index in little-endian.
    pub outpoint: [u8; 36],
    pub h1: P1,
    pub c1: P1,
    pub h2: P2,
    pub c2: P2,
}

#[derive(Clone, Debug)]
pub struct CrossProof {
    pub c: u128,
    pub sv: U256,
    pub s1: S1,
    pub s2: S2,
}

impl CrossProof {
    pub const BYTES: usize = 16 + 31 + 32 + 66;
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.c.to_be_bytes().to_vec();
        out.extend_from_slice(&self.sv.to_be_bytes().as_slice()[1..]);
        out.extend_from_slice(&self.s1.to_bytes());
        out.extend_from_slice(&crate::curve::P521::scalar_to_be(&self.s2));
        out
    }
}

fn cross_challenge(st: &CrossStatement, r1: &P1, r2: &P2) -> u128 {
    let h: [u8; 32] = tagged(b"CT-P521/cross-value")
        .chain_update(st.outpoint)
        .chain_update(ser1(&st.h1))
        .chain_update(ser1(&st.c1))
        .chain_update(ser2(&st.h2))
        .chain_update(ser2(&st.c2))
        .chain_update(ser1(r1))
        .chain_update(ser2(r2))
        .finalize()
        .into();
    u128::from_be_bytes(h[..16].try_into().unwrap())
}

fn sv_bounds() -> (U256, U256) {
    (U256::ONE.shl_vartime(BX + BC), U256::ONE.shl_vartime(BX + BC + BF))
}

/// Returns the proof and the number of attempts (aborts happen with probability 2^-56).
pub fn prove(st: &CrossStatement, v: u64, r1: &S1, r2: &S2) -> (CrossProof, u32) {
    let mut rng = rand::rng();
    let (lo, hi) = sv_bounds();
    let mut attempts = 0;
    loop {
        attempts += 1;
        let mut b = [0u8; 32];
        rand::RngExt::fill(&mut rng, &mut b);
        b[0] = 0; // 248-bit mask
        let rho_v = U256::from_be_slice(&b);
        let rho1 = S1::random(&mut rng);
        let rho2 = S2::random(&mut rng);
        let r1p = st.h1 * s1_from_u256(&rho_v) + P1::GENERATOR * rho1;
        let r2p = st.h2 * s2_from_u256(&rho_v) + P2::GENERATOR * rho2;
        let c = cross_challenge(st, &r1p, &r2p);
        let cv = U256::from_u128(c).wrapping_mul(&U256::from_u64(v));
        let sv = rho_v.wrapping_add(&cv);
        if sv < lo || sv >= hi {
            continue;
        }
        let c1s = s1_from_u256(&U256::from_u128(c));
        let c2s = s2_from_u256(&U256::from_u128(c));
        return (
            CrossProof {
                c,
                sv,
                s1: rho1 + c1s * r1,
                s2: rho2 + c2s * r2,
            },
            attempts,
        );
    }
}

pub fn verify(st: &CrossStatement, pf: &CrossProof) -> bool {
    let (lo, hi) = sv_bounds();
    if pf.sv < lo || pf.sv >= hi {
        return false;
    }
    let c1s = s1_from_u256(&U256::from_u128(pf.c));
    let c2s = s2_from_u256(&U256::from_u128(pf.c));
    let r1p = st.h1 * s1_from_u256(&pf.sv) + P1::GENERATOR * pf.s1 - st.c1 * c1s;
    let r2p = st.h2 * s2_from_u256(&pf.sv) + P2::GENERATOR * pf.s2 - st.c2 * c2s;
    cross_challenge(st, &r1p, &r2p) == pf.c
}

/// Asset ring statement: `C_A1 - H1_k = a1 G1` and `C_A2 - H2_k = a2 G2` for some `k`.
#[derive(Clone)]
pub struct AssetRingStatement {
    /// The spent outpoint, as in [`CrossStatement`].
    pub outpoint: [u8; 36],
    pub ca1: P1,
    pub ca2: P2,
    pub candidates: Vec<(P1, P2)>,
}

#[derive(Clone, Debug)]
pub struct AssetRingProof {
    pub e0: [u8; 32],
    pub s1: Vec<S1>,
    pub s2: Vec<S2>,
}

impl AssetRingProof {
    pub fn bytes(n: usize) -> usize {
        32 + n * (32 + 66)
    }
}

fn ring_challenge(st: &AssetRingStatement, k: usize, r1: &P1, r2: &P2) -> [u8; 32] {
    let mut h = tagged(b"CT-P521/cross-asset")
        .chain_update(st.outpoint)
        .chain_update(ser1(&st.ca1))
        .chain_update(ser2(&st.ca2));
    for (a, b) in &st.candidates {
        h.update(ser1(a));
        h.update(ser2(b));
    }
    h.chain_update((k as u32).to_be_bytes())
        .chain_update(ser1(r1))
        .chain_update(ser2(r2))
        .finalize()
        .into()
}

fn e_scalars(e: &[u8; 32]) -> (S1, S2) {
    let x = U256::from_be_slice(e);
    (<S1 as Reduce<U256>>::reduce(&x), s2_from_u256(&x))
}

pub fn prove_asset(st: &AssetRingStatement, t: usize, a1: &S1, a2: &S2) -> AssetRingProof {
    let mut rng = rand::rng();
    let n = st.candidates.len();
    let mut s1 = vec![S1::ZERO; n];
    let mut s2 = vec![S2::ZERO; n];
    let mut es = vec![[0u8; 32]; n];
    let al1 = S1::random(&mut rng);
    let al2 = S2::random(&mut rng);
    let mut e = ring_challenge(st, t, &(P1::GENERATOR * al1), &(P2::GENERATOR * al2));
    let mut k = (t + 1) % n;
    while k != t {
        es[k] = e;
        s1[k] = S1::random(&mut rng);
        s2[k] = S2::random(&mut rng);
        let (e1, e2) = e_scalars(&e);
        let r1 = P1::GENERATOR * s1[k] - (st.ca1 - st.candidates[k].0) * e1;
        let r2 = P2::GENERATOR * s2[k] - (st.ca2 - st.candidates[k].1) * e2;
        e = ring_challenge(st, k, &r1, &r2);
        k = (k + 1) % n;
    }
    es[t] = e;
    let (e1, e2) = e_scalars(&e);
    s1[t] = al1 + e1 * a1;
    s2[t] = al2 + e2 * a2;
    AssetRingProof { e0: es[0], s1, s2 }
}

pub fn verify_asset(st: &AssetRingStatement, pf: &AssetRingProof) -> bool {
    let mut e = pf.e0;
    for k in 0..st.candidates.len() {
        let (e1, e2) = e_scalars(&e);
        let r1 = P1::GENERATOR * pf.s1[k] - (st.ca1 - st.candidates[k].0) * e1;
        let r2 = P2::GENERATOR * pf.s2[k] - (st.ca2 - st.candidates[k].1) * e2;
        e = ring_challenge(st, k, &r1, &r2);
    }
    e == pf.e0
}
