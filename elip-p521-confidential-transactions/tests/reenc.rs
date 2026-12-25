//! Full verification by re-encryption: correctness on real proofs, soundness against other amounts,
//! and the attacks that the infinity check and the nonce check of ring 0 stop.
use ct_p521::bmrp::{self, Params, prove_params};
use ct_p521::circuit::Ckt;
use ct_p521::curve::{CtCurve, P521, Secp, p521_asset_blinder, random_scalar, secp_from_elements};
use ct_p521::gadgets::int::int_val;
use ct_p521::genrand::{self, Kind};
use ct_p521::migration::{SCRIPT, liquid_output, liquid_output_kmac, p521_output};
use ct_p521::reenc::{self, ReEncStatement};
use elliptic_curve::Field;
use elliptic_curve::group::Group;
use secp256k1_zkp::{Generator, PedersenCommitment, RangeProof, Secp256k1};

const LBTC: [u8; 32] = [0x6d; 32];

fn run(st: &ReEncStatement, nonce: &[u8; 32], v: u64) -> (bool, u128, Ckt) {
    let mut c = Ckt::new();
    let a = reenc::reenc_circuit(&mut c, st, nonce, v);
    (c.ok(), int_val(&a), c)
}

#[test]
fn accepts_true_openings_and_rejects_others() {
    let mut cases: Vec<(ReEncStatement, [u8; 32], u64, &str)> = vec![];
    for value in [5_000_000u64, 3 << 50] {
        let o = liquid_output(value, LBTC);
        cases.push((o.statement(), o.nonce, o.v(), "secp256k1, RFC 6979 (secp256k1-zkp)"));
        let o = liquid_output_kmac(value, LBTC);
        cases.push((o.statement(), o.nonce, o.v(), "secp256k1, KMAC128"));
        let o = p521_output(value, LBTC);
        cases.push((o.statement(), o.nonce, o.v(), "P-521, KMAC128"));
    }
    for (st, nonce, v, what) in &cases {
        let (ok, amount, _) = run(st, nonce, *v);
        assert!(ok, "{what}");
        assert_eq!(amount, (*v + 1) as u128);
        assert!(reenc::reenc_native_for(st, nonce, *v), "{what}");
        for wrong in [v + 1, v - 1, v ^ (1 << 20), v ^ (3 << 48), v + (1 << 50)] {
            assert!(!run(st, nonce, wrong).0, "{what}: accepted {wrong}");
        }
        assert!(!run(st, &[1u8; 32], *v).0, "{what}: other seed");
        let mut st2 = st.clone();
        st2.asset = [0x11; 32];
        assert!(!run(&st2, nonce, *v).0, "{what}: other asset");
    }
}

/// The key expansion and the re-encryption checks cost a fixed number of AND gates; the nonce
/// check of ring 0 adds one product `e x_0` and `h c`, whose cost depends slightly on the public
/// challenges.
#[test]
fn costs() {
    let o = liquid_output(1000, LBTC);
    let (ok, _, c) = run(&o.statement(), &o.nonce, o.v());
    assert!(ok);
    assert_eq!(c.cost.sha256, 1242);
    let k = liquid_output_kmac(1000, LBTC);
    let p = p521_output(1000, LBTC);
    // KMAC128: x_0 fits into the last squeezed block on secp256k1 and costs one more
    // permutation on P-521.
    for (st, nonce, v, perms, lo, hi) in [
        (k.statement(), k.nonce, k.v(), 21u64, 130_000u64, 150_000u64),
        (p.statement(), p.nonce, p.v(), 43, 270_000, 300_000),
    ] {
        let mut st0 = st.clone();
        st0.nonce_check = false;
        let (ok0, _, c0) = run(&st0, &nonce, v);
        assert!(ok0);
        assert_eq!(c0.cost.and, 38_400 * perms + 116);
        let (ok1, _, c1) = run(&st, &nonce, v);
        assert!(ok1);
        let d = c1.cost.and - c0.cost.and;
        assert!(lo < d && d < hi, "nonce check: {d} AND");
    }
}

/// `ring0_challenges` agrees with full verification.
#[test]
fn ring0_challenges_match_verification() {
    let o = liquid_output(77_777, LBTC);
    let (c, h) = o.points();
    let ver = bmrp::verify::<Secp>(&o.proof, &c, &h, &SCRIPT).unwrap();
    assert_eq!(
        bmrp::ring0_challenges::<Secp>(&o.proof, &c, &h, &SCRIPT).unwrap(),
        ver.ev[..4]
    );
    let p = p521_output(77_777, LBTC);
    let ver = bmrp::verify::<P521>(&p.proof, &p.commitment, &p.gen_h, &SCRIPT).unwrap();
    assert_eq!(
        bmrp::ring0_challenges::<P521>(&p.proof, &p.commitment, &p.gen_h, &SCRIPT).unwrap(),
        ver.ev[..4]
    );
}

/// A creator who sets ring `R`'s blinder to zero makes its true response `s = k - e * 0 = k` free.
/// Filling every position of the ring with its pad makes the predicate accept every digit of that ring.
/// The proof is rejected by range-proof verification, because `C_R - d B^R H` is the point at
/// infinity; on secp256k1 by secp256k1-zkp itself.
fn zero_blinder_proof<C: CtCurve>(
    value: u64,
    gen_h: &C::P,
    blind: &C::S,
    nonce: &[u8; 32],
    abf: &[u8],
    ring: usize,
    new_digit: usize,
) -> (Vec<u8>, C::P, u64) {
    let (p, v, secidx): (Params, u64, Vec<usize>) = prove_params::<C>(value, 1, 52).unwrap();
    let commit = bmrp::commit::<C>(value, blind, gen_h);
    let last = p.rings - 1;
    let v2 = (v & !(3u64 << (2 * ring))) | ((new_digit as u64) << (2 * ring));
    assert_ne!(v2, v);
    assert_eq!(secidx[last], ((v2 >> (2 * last)) & 3) as usize, "keep the last digit");
    // Message for the target opening v2.
    let mut prep = vec![vec![0u8; C::SB]; p.rings * 4];
    let put = |prep: &mut Vec<Vec<u8>>, slot: usize, item: &[u8]| {
        let n = prep[slot].len();
        prep[slot][n - item.len()..].copy_from_slice(item);
    };
    put(&mut prep, 0, &LBTC);
    put(&mut prep, 1, abf);
    put(
        &mut prep,
        4 * last + bmrp::value_index(4, secidx[last]),
        &bmrp::value_slot(v2),
    );
    let tail = bmrp::tail::<C>(&commit, gen_h, &p.header);
    let km = genrand::key_material::<C>(Kind::Kmac128, nonce, &tail, &p.rsizes, &prep).unwrap();
    let mut sec = km.sec.clone();
    // Ring `ring` gets blinder 0; the last ring absorbs the difference.
    sec[last] = sec[last] + sec[ring];
    sec[ring] = C::S::ZERO;
    sec[last] += blind;
    let k: Vec<C::S> = (0..p.rings).map(|i| km.s[4 * i + secidx[i]]).collect();
    let proof = bmrp::sign_raw::<C>(&p, &commit, gen_h, &sec, km.s, &k, &secidx, &SCRIPT).expect("sign");
    (proof, commit, v2)
}

#[test]
fn zero_blinder_attack_needs_the_infinity_check() {
    // P-521.
    let blind = random_scalar::<P521>();
    let sigma = [9u8; 32];
    let h = P521::asset_generator(&LBTC) + p521::ProjectivePoint::generator() * p521_asset_blinder(&sigma);
    let nonce = [3u8; 32];
    let value = 1 + (2u64 << 10) + 12_345;
    let (proof, commit, v2) = zero_blinder_proof::<P521>(value, &h, &blind, &nonce, &sigma, 5, 1);
    let st = ReEncStatement::new::<P521>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &sigma).unwrap();
    let (ok, amount, _) = run(&st, &nonce, v2);
    assert!(ok, "the predicate accepts the other amount");
    assert_ne!(amount, value as u128);
    assert!(
        bmrp::verify::<P521>(&proof, &commit, &h, &SCRIPT).is_none(),
        "verification rejects"
    );
    assert!(!reenc::native_checks::<P521>(
        &proof, &commit, &h, &SCRIPT, &LBTC, &sigma
    ));

    // secp256k1, checked by secp256k1-zkp.
    let out = liquid_output(value, LBTC);
    let h = secp_from_elements(&out.generator);
    let blind = Secp::scalar_from_be(&out.vbf).unwrap();
    let (proof, commit, v2) = zero_blinder_proof::<Secp>(value, &h, &blind, &out.nonce, &out.abf, 5, 1);
    let st = ReEncStatement::new::<Secp>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &out.abf).unwrap();
    assert!(run(&st, &out.nonce, v2).0, "the predicate accepts the other amount");
    let secp = Secp256k1::new();
    assert_eq!(Secp::rp_bytes(&commit)[1..], out.commitment[1..]);
    let zkp_ok = RangeProof::from_slice(&proof)
        .unwrap()
        .verify(
            &secp,
            PedersenCommitment::from_slice(&out.commitment).unwrap(),
            &SCRIPT,
            Generator::from_slice(&out.generator).unwrap(),
        )
        .is_ok();
    assert!(!zkp_ok, "secp256k1-zkp rejects");
}

/// A creator whose true digit in ring 0 is 0 has the asset id in the true position of ring 0, where
/// the predicate without its nonce check does not look at it.  Writing the encoding of `v + 1` into the amount slot, the creator
/// gives up the honest opening and gets one with digit 1 in ring 0: the predicate then checks position
/// `(0, 0)` against the claimed asset, which the opener sets to `s_00 ^ pad_00`, and leaves the
/// asset blinder in position `(0, 1)` unchecked.
fn asset_wildcard_proof<C: CtCurve>(
    value: u64,
    gen_h: &C::P,
    blind: &C::S,
    nonce: &[u8; 32],
    abf: &[u8],
) -> (Vec<u8>, C::P, u64, u64) {
    let (p, v, secidx): (Params, u64, Vec<usize>) = prove_params::<C>(value, 1, 52).unwrap();
    assert_eq!(secidx[0], 0, "the asset sits in the true position");
    let commit = bmrp::commit::<C>(value, blind, gen_h);
    let last = p.rings - 1;
    let mut prep = vec![vec![0u8; C::SB]; p.rings * 4];
    let put = |prep: &mut Vec<Vec<u8>>, slot: usize, item: &[u8]| {
        let n = prep[slot].len();
        prep[slot][n - item.len()..].copy_from_slice(item);
    };
    put(&mut prep, 0, &LBTC);
    put(&mut prep, 1, abf);
    put(
        &mut prep,
        4 * last + bmrp::value_index(4, secidx[last]),
        &bmrp::value_slot(v + 1),
    );
    let tail = bmrp::tail::<C>(&commit, gen_h, &p.header);
    let km = genrand::key_material::<C>(Kind::Kmac128, nonce, &tail, &p.rsizes, &prep).unwrap();
    let mut sec = km.sec.clone();
    sec[last] += blind;
    let k: Vec<C::S> = (0..p.rings).map(|i| km.s[4 * i + secidx[i]]).collect();
    let proof = bmrp::sign_raw::<C>(&p, &commit, gen_h, &sec, km.s, &k, &secidx, &SCRIPT).expect("sign");
    (proof, commit, v, v + 1)
}

/// The identifier the opener must claim: `s_00 ^ pad_00`, split into the bytes in front of the
/// 32-byte asset slot and the asset id itself.
fn wildcard_asset(st: &ReEncStatement, nonce: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let prep = vec![vec![0u8; st.sb]; st.rings() * 4];
    let pad = match st.sb {
        32 => genrand::key_material::<Secp>(st.kind, nonce, &st.tail, &st.rsizes, &prep)
            .unwrap()
            .pads[0]
            .clone(),
        _ => genrand::key_material::<P521>(st.kind, nonce, &st.tail, &st.rsizes, &prep)
            .unwrap()
            .pads[0]
            .clone(),
    };
    let t: Vec<u8> = st.s[0][0].iter().zip(&pad).map(|(a, b)| a ^ b).collect();
    let (pre, a) = t.split_at(st.sb - 32);
    (pre.to_vec(), a.try_into().unwrap())
}

#[test]
fn asset_in_the_true_position() {
    let value = 1 + 4 * 12_345;

    // secp256k1: the slot is exactly the asset id, so the wildcard always fits.
    let out = liquid_output(value, LBTC);
    let h = secp_from_elements(&out.generator);
    let blind = Secp::scalar_from_be(&out.vbf).unwrap();
    let (proof, commit, v, v2) = asset_wildcard_proof::<Secp>(value, &h, &blind, &out.nonce, &out.abf);
    assert!(bmrp::verify::<Secp>(&proof, &commit, &h, &SCRIPT).is_some());
    let st = ReEncStatement::new::<Secp>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &out.abf).unwrap();
    assert!(!run(&st, &out.nonce, v).0, "the honest opening is given up");
    let (pre, wild) = wildcard_asset(&st, &out.nonce);
    assert!(pre.is_empty());
    let mut st2 = st.clone();
    st2.asset = wild;
    st2.abf = vec![0x42; 32];
    st2.nonce_check = false;
    let (ok, amount, _) = run(&st2, &out.nonce, v2);
    assert!(
        ok,
        "without the nonce check: v + 1 of a random asset with any asset blinder"
    );
    assert_eq!(amount, (v2 + 1) as u128);
    st2.nonce_check = true;
    assert!(!run(&st2, &out.nonce, v2).0, "the nonce check rejects it");
    assert!(!reenc::reenc_native_for(&st2, &out.nonce, v2));

    // P-521: the asset id is right-aligned in a 66-byte slot, so the wildcard must also clear the
    // 34 bytes in front of it, which a random response does with probability 2^-265.
    let blind = random_scalar::<P521>();
    let sigma = [10u8; 32];
    let h = P521::asset_generator(&LBTC) + p521::ProjectivePoint::generator() * p521_asset_blinder(&sigma);
    let nonce = [5u8; 32];
    let (proof, commit, v, v2) = asset_wildcard_proof::<P521>(value, &h, &blind, &nonce, &sigma);
    assert!(bmrp::verify::<P521>(&proof, &commit, &h, &SCRIPT).is_some());
    let st = ReEncStatement::new::<P521>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &sigma).unwrap();
    assert!(!run(&st, &nonce, v).0);
    let (pre, wild) = wildcard_asset(&st, &nonce);
    assert_eq!(pre.len(), 34);
    assert!(pre.iter().any(|&b| b != 0));
    let mut st2 = st.clone();
    st2.asset = wild;
    for check in [false, true] {
        st2.nonce_check = check;
        assert!(!run(&st2, &nonce, v2).0, "no 32-byte asset id matches");
        assert!(!reenc::reenc_native_for(&st2, &nonce, v2));
    }
}

/// The other half of the same gap, and the worse one: if the true digit of ring 0 is 1, the asset
/// blinder sits in the true position, and without the nonce check nothing pins it.  A creator who commits `C_A` to a worthless asset but writes another, issued
/// asset id (here L-BTC) into position `(0, 0)` gets an opening for L-BTC: the predicate checks position
/// `(0, 0)` against the written id, leaves the blinder unchecked, and after a break of discrete
/// logarithms `C_A = H(A_fake) + r' G` has a solution `r'`.  The 66-byte slot does not help, since
/// the creator writes the id with its zero bytes in front.  On P-521 (version 2) the message holds
/// the seed `sigma` of the blinder instead, so the opener must also find a seed with
/// `hash_to_field(sigma) = r'`, a preimage; the circuit without the nonce check is fooled all the
/// same.
fn fake_asset_proof<C: CtCurve>(
    value: u64,
    gen_h: &C::P,
    blind: &C::S,
    nonce: &[u8; 32],
    abf: &[u8],
) -> (Vec<u8>, C::P, u64) {
    let (p, v, secidx): (Params, u64, Vec<usize>) = prove_params::<C>(value, 1, 52).unwrap();
    assert_eq!(secidx[0], 1, "the asset blinder sits in the true position");
    let commit = bmrp::commit::<C>(value, blind, gen_h);
    let last = p.rings - 1;
    let mut prep = vec![vec![0u8; C::SB]; p.rings * 4];
    let put = |prep: &mut Vec<Vec<u8>>, slot: usize, item: &[u8]| {
        let n = prep[slot].len();
        prep[slot][n - item.len()..].copy_from_slice(item);
    };
    put(&mut prep, 0, &LBTC);
    put(&mut prep, 1, abf);
    put(
        &mut prep,
        4 * last + bmrp::value_index(4, secidx[last]),
        &bmrp::value_slot(v),
    );
    let tail = bmrp::tail::<C>(&commit, gen_h, &p.header);
    let km = genrand::key_material::<C>(Kind::Kmac128, nonce, &tail, &p.rsizes, &prep).unwrap();
    let mut sec = km.sec.clone();
    sec[last] += blind;
    let k: Vec<C::S> = (0..p.rings).map(|i| km.s[4 * i + secidx[i]]).collect();
    let proof = bmrp::sign_raw::<C>(&p, &commit, gen_h, &sec, km.s, &k, &secidx, &SCRIPT).expect("sign");
    (proof, commit, v)
}

#[test]
fn asset_blinder_in_the_true_position() {
    const WORTHLESS: [u8; 32] = [0x11; 32];
    let value = 2 + 4 * 12_345;
    for curve in ["secp256k1", "P-521"] {
        let nonce = [7u8; 32];
        let mut st = if curve == "secp256k1" {
            let abf = random_scalar::<Secp>();
            let blind = random_scalar::<Secp>();
            let h = Secp::asset_generator(&WORTHLESS) + k256::ProjectivePoint::GENERATOR * abf;
            let (proof, commit, v) = fake_asset_proof::<Secp>(value, &h, &blind, &nonce, &Secp::scalar_to_be(&abf));
            assert!(bmrp::verify::<Secp>(&proof, &commit, &h, &SCRIPT).is_some());
            // The opener claims L-BTC with a blinder it would get from a discrete logarithm.
            let other: [u8; 32] = Secp::scalar_to_be(&random_scalar::<Secp>()).try_into().unwrap();
            let st = ReEncStatement::new::<Secp>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &other).unwrap();
            (st, v)
        } else {
            let sigma = [12u8; 32];
            let blind = random_scalar::<P521>();
            let h = P521::asset_generator(&WORTHLESS) + p521::ProjectivePoint::generator() * p521_asset_blinder(&sigma);
            let (proof, commit, v) = fake_asset_proof::<P521>(value, &h, &blind, &nonce, &sigma);
            assert!(bmrp::verify::<P521>(&proof, &commit, &h, &SCRIPT).is_some());
            // In version 2 the opener reveals a seed, and N2 needs `hash_to_field(seed)` to be the
            // discrete logarithm of `C_A - H(L-BTC)`: a preimage.  The circuit alone is still fooled.
            let other = [13u8; 32];
            assert!(!reenc::native_checks::<P521>(
                &proof, &commit, &h, &SCRIPT, &LBTC, &other
            ));
            let st = ReEncStatement::new::<P521>(Kind::Kmac128, &proof, &commit, &h, &SCRIPT, LBTC, &other).unwrap();
            (st, v)
        };
        let v = st.1;
        st.0.nonce_check = false;
        assert!(
            run(&st.0, &nonce, v).0,
            "{curve}: without the nonce check, L-BTC for an output committed to another asset"
        );
        st.0.nonce_check = true;
        assert!(!run(&st.0, &nonce, v).0, "{curve}: the nonce check rejects it");
        assert!(!reenc::reenc_native_for(&st.0, &nonce, v));
    }
}
