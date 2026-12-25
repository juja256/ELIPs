//! The range-proof implementation against secp256k1-zkp, and on P-521.
use ct_p521::bmrp::{self, Opening};
use ct_p521::curve::{CtCurve, P521, Secp, random_scalar};
use ct_p521::genrand::Kind;
use ct_p521::migration::{SCRIPT, liquid_output, liquid_output_kmac, p521_output};
use secp256k1_zkp::{Generator, PedersenCommitment, RangeProof, Secp256k1, SecretKey};

const LBTC: [u8; 32] = [0x6d; 32];

fn zkp_verify(out: &ct_p521::migration::LiquidOutput) -> bool {
    let secp = Secp256k1::new();
    RangeProof::from_slice(&out.proof)
        .unwrap()
        .verify(
            &secp,
            PedersenCommitment::from_slice(&out.commitment).unwrap(),
            &out.script,
            Generator::from_slice(&out.generator).unwrap(),
        )
        .is_ok()
}

fn zkp_rewind(out: &ct_p521::migration::LiquidOutput) -> Option<u64> {
    let secp = Secp256k1::new();
    RangeProof::from_slice(&out.proof)
        .unwrap()
        .rewind(
            &secp,
            PedersenCommitment::from_slice(&out.commitment).unwrap(),
            SecretKey::from_slice(&out.nonce).unwrap(),
            &out.script,
            Generator::from_slice(&out.generator).unwrap(),
        )
        .ok()
        .map(|(o, _)| o.value)
}

#[test]
fn rfc6979_signer_reproduces_secp256k1_zkp_byte_for_byte() {
    for value in [
        1u64,
        2,
        123_456_789,
        2_100_000_000_000_000,
        (1 << 52) - 1,
        3 << 50,
        (1 << 60) + 5,
    ] {
        let out = liquid_output(value, LBTC);
        let (c, h) = out.points();
        let o = Opening::<Secp> {
            value,
            min_value: 1,
            min_bits: 52,
            blind: Secp::scalar_from_be(&out.vbf).unwrap(),
            nonce: out.nonce,
            message: &[LBTC.to_vec(), out.abf.to_vec()],
            extra: &out.script,
        };
        let ours = bmrp::sign::<Secp>(Kind::Rfc6979, &o, &c, &h).expect("sign");
        assert_eq!(ours, out.proof, "value {value}");
        let r = bmrp::rewind::<Secp>(Kind::Rfc6979, &out.proof, &c, &h, &out.nonce, &out.script).expect("rewind");
        assert_eq!(r.value, value);
        assert_eq!(r.message[0], LBTC.to_vec());
        assert_eq!(r.message[1], out.abf.to_vec());
    }
}

#[test]
fn kmac_proofs_pass_secp256k1_zkp_verification() {
    for value in [1u64, 7, 123_456_789, (1 << 52) - 1, 3 << 50] {
        let out = liquid_output_kmac(value, LBTC);
        assert_eq!(out.proof.len(), 4174);
        // Consensus code accepts the proof unchanged...
        assert!(zkp_verify(&out), "value {value}");
        // ...but an old wallet cannot rewind it, so the key expansion must be signalled.
        assert_eq!(zkp_rewind(&out), None);
        let (c, h) = out.points();
        let r = bmrp::rewind::<Secp>(Kind::Kmac128, &out.proof, &c, &h, &out.nonce, &out.script).expect("rewind");
        assert_eq!(r.value, value);
        assert_eq!(r.blind, Secp::scalar_from_be(&out.vbf).unwrap());
        assert_eq!(r.message[1], out.abf.to_vec());
        assert!(bmrp::rewind::<Secp>(Kind::Rfc6979, &out.proof, &c, &h, &out.nonce, &out.script).is_none());
    }
}

#[test]
fn p521_sign_verify_rewind() {
    for value in [1u64, 42, 987_654_321, (1 << 52) - 1, 3 << 50] {
        let o = p521_output(value, LBTC);
        assert_eq!(o.proof.len(), bmrp::proof_len::<P521>(26));
        assert_eq!(o.proof.len(), 8561);
        assert_eq!(o.proof[0], 0x02, "version byte");
        let mut other = o.proof.clone();
        other[0] = 0x03;
        assert!(
            bmrp::verify::<P521>(&other, &o.commitment, &o.gen_h, &SCRIPT).is_none(),
            "unknown version"
        );
        let v = bmrp::verify::<P521>(&o.proof, &o.commitment, &o.gen_h, &SCRIPT).expect("verify");
        assert_eq!((v.min_value, v.max_value), (1, (1 << 52)));
        assert!(bmrp::verify::<P521>(&o.proof, &o.commitment, &o.gen_h, b"other").is_none());
        let r =
            bmrp::rewind::<P521>(Kind::Kmac128, &o.proof, &o.commitment, &o.gen_h, &o.nonce, &SCRIPT).expect("rewind");
        assert_eq!(r.value, value);
        assert_eq!(r.blind, o.blind);
        let mut a = vec![0u8; 34];
        a.extend_from_slice(&LBTC);
        assert_eq!(r.message[0], a);
        let mut s = vec![0u8; 34];
        s.extend_from_slice(&o.sigma);
        assert_eq!(r.message[1], s, "the seed of the asset blinder");
        assert_eq!(ct_p521::curve::p521_asset_blinder(&o.sigma), o.abf);
        assert_eq!(
            o.gen_h,
            P521::asset_generator(&LBTC) + p521::ProjectivePoint::GENERATOR * o.abf
        );
        assert!(bmrp::rewind::<P521>(Kind::Kmac128, &o.proof, &o.commitment, &o.gen_h, &[7u8; 32], &SCRIPT).is_none());
    }
}

#[test]
fn p521_odd_mantissa_and_no_minimum() {
    let blind = random_scalar::<P521>();
    let h = P521::asset_generator(&LBTC);
    for (value, min_value, bits) in [(5u64, 0u64, 51usize), (1 << 40, 3, 41), (0, 0, 3)] {
        let c = bmrp::commit::<P521>(value, &blind, &h);
        let o = Opening::<P521> {
            value,
            min_value,
            min_bits: bits,
            blind,
            nonce: [9; 32],
            message: &[],
            extra: b"",
        };
        let p = bmrp::sign::<P521>(Kind::Kmac128, &o, &c, &h).expect("sign");
        assert!(bmrp::verify::<P521>(&p, &c, &h, b"").is_some());
        if bits > 1 {
            assert_eq!(
                bmrp::rewind::<P521>(Kind::Kmac128, &p, &c, &h, &[9; 32], b"")
                    .expect("rewind")
                    .value,
                value
            );
        }
    }
}

/// Version 2 requires at least two rings: a well-formed single-ring P-521 proof is rejected,
/// while the same construction with two rings verifies.
#[test]
fn version2_needs_two_rings() {
    use ct_p521::bmrp::{prove_params, sign_raw};
    use elliptic_curve::Field;
    let h = P521::asset_generator(&LBTC);
    for (min_bits, accept) in [(2usize, false), (4, true)] {
        let value = 3u64;
        let (p, _v, secidx) = prove_params::<P521>(value, 1, min_bits).unwrap();
        let mut rng = rand::rng();
        let sec: Vec<p521::Scalar> = (0..p.rings).map(|_| p521::Scalar::random(&mut rng)).collect();
        let blind: p521::Scalar = sec.iter().copied().sum();
        let commit = bmrp::commit::<P521>(value, &blind, &h);
        let s: Vec<p521::Scalar> = (0..4 * p.rings).map(|_| p521::Scalar::random(&mut rng)).collect();
        let k: Vec<p521::Scalar> = (0..p.rings).map(|_| p521::Scalar::random(&mut rng)).collect();
        let proof = sign_raw::<P521>(&p, &commit, &h, &sec, s, &k, &secidx, &SCRIPT).unwrap();
        assert_eq!(p.rings == 1, !accept);
        assert_eq!(
            bmrp::verify::<P521>(&proof, &commit, &h, &SCRIPT).is_some(),
            accept,
            "rings = {}",
            p.rings
        );
    }
    // A wallet does not create a single-ring version-2 proof.
    let o = Opening::<P521> {
        value: 3,
        min_value: 1,
        min_bits: 2,
        blind: p521::Scalar::ONE,
        nonce: [1; 32],
        message: &[LBTC.to_vec(), vec![0; 32]],
        extra: &SCRIPT,
    };
    let commit = bmrp::commit::<P521>(3, &p521::Scalar::ONE, &h);
    assert!(bmrp::sign::<P521>(Kind::Kmac128, &o, &commit, &h).is_none());
}
