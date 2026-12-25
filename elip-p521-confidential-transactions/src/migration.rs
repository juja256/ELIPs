//! Outputs and composed migration relations.
//!
//! A migration transaction spends old outputs and creates P-521 outputs.  With revealed assets the
//! relation is, per asset `A`:
//!
//! ```text
//!   for every input:   Verify_full,ReEnc holds for (eta_in, v_in) on its range proof
//!   for every output:  Verify_full,ReEnc holds for (eta_out, v_out) on its range proof
//!   sum v_in = sum v_out + fee                                      [integers]
//! ```
//!
//! An output is bound to its amount by `Verify_full,ReEnc` while DL is hard in its group, so neither side needs
//! group arithmetic in the circuit.
use crate::bmrp::{self, Opening};
use crate::circuit::{Bit, Ckt, Cost};
use crate::curve::{CtCurve, P521, Secp, random_scalar_with, secp_from_elements};
use crate::gadgets::int;
use crate::genrand::Kind;
use crate::reenc::{self, ReEncStatement};
use secp256k1_zkp::{Generator, PedersenCommitment, RangeProof, Secp256k1, SecretKey, Tag, Tweak};

pub const SCRIPT: [u8; 22] = [
    0x00, 0x14, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
    0x5a, 0x5a, 0x5a,
];

/// A confidential `secp256k1` output with commitments from `secp256k1-zkp`.
pub struct LiquidOutput {
    pub kind: Kind,
    pub value: u64,
    pub asset: [u8; 32],
    pub abf: [u8; 32],
    pub vbf: [u8; 32],
    pub nonce: [u8; 32],
    pub generator: [u8; 33],
    pub commitment: [u8; 33],
    pub script: Vec<u8>,
    pub proof: Vec<u8>,
}

/// An output as Elements creates it today (`BlindTransaction`): `min_value = 1`, exponent 0,
/// 52 bits, message `asset || abf`, extra commitment the scriptPubKey, range proof by
/// `secp256k1_rangeproof_sign`.
pub fn liquid_output(value: u64, asset: [u8; 32]) -> LiquidOutput {
    liquid_output_seeded(value, asset, rand::random())
}

/// [`liquid_output`] with its blinders and seed drawn from a generator seeded with `seed`, so that
/// measurements on it are reproducible.
pub fn liquid_output_seeded(value: u64, asset: [u8; 32], seed: u64) -> LiquidOutput {
    let mut rng = <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(seed);
    let (mut out, generator, com, vbf) = liquid_commitments(value, asset, &mut rng);
    let mut msg = asset.to_vec();
    msg.extend_from_slice(&out.abf);
    let secp = Secp256k1::new();
    let nonce = SecretKey::from_slice(&out.nonce).unwrap();
    out.proof = RangeProof::new(&secp, 1, com, value, vbf, &msg, &out.script, nonce, 0, 52, generator)
        .expect("rangeproof")
        .serialize();
    out
}

/// The same output with its range proof made by this crate's signer and the KMAC128 key expansion.
pub fn liquid_output_kmac(value: u64, asset: [u8; 32]) -> LiquidOutput {
    liquid_output_kmac_seeded(value, asset, rand::random())
}

/// [`liquid_output_kmac`] with reproducible randomness.
pub fn liquid_output_kmac_seeded(value: u64, asset: [u8; 32], seed: u64) -> LiquidOutput {
    let mut rng = <rand_08::rngs::StdRng as rand_08::SeedableRng>::seed_from_u64(seed);
    loop {
        let (mut out, _, _, _) = liquid_commitments(value, asset, &mut rng);
        out.kind = Kind::Kmac128;
        let (c, h) = out.points();
        let o = Opening::<Secp> {
            value,
            min_value: 1,
            min_bits: 52,
            blind: Secp::scalar_from_be(&out.vbf).unwrap(),
            nonce: out.nonce,
            message: &[asset.to_vec(), out.abf.to_vec()],
            extra: &out.script,
        };
        if let Some(p) = bmrp::sign::<Secp>(Kind::Kmac128, &o, &c, &h) {
            out.proof = p;
            return out;
        }
    }
}

fn liquid_commitments(
    value: u64,
    asset: [u8; 32],
    rng: &mut rand_08::rngs::StdRng,
) -> (LiquidOutput, Generator, PedersenCommitment, Tweak) {
    let secp = Secp256k1::new();
    let abf = Tweak::new(rng);
    let vbf = Tweak::new(rng);
    let generator = Generator::new_blinded(&secp, Tag::from(asset), abf);
    let com = PedersenCommitment::new(&secp, value, vbf, generator);
    let nonce = SecretKey::new(rng);
    let out = LiquidOutput {
        kind: Kind::Rfc6979,
        value,
        asset,
        abf: *abf.as_ref(),
        vbf: *vbf.as_ref(),
        nonce: nonce.secret_bytes(),
        generator: generator.serialize(),
        commitment: com.serialize(),
        script: SCRIPT.to_vec(),
        proof: vec![],
    };
    (out, generator, com, vbf)
}

impl LiquidOutput {
    pub fn points(&self) -> (k256::ProjectivePoint, k256::ProjectivePoint) {
        (
            secp_from_elements(&self.commitment),
            secp_from_elements(&self.generator),
        )
    }
    pub fn abf_scalar(&self) -> k256::Scalar {
        Secp::scalar_from_be(&self.abf).unwrap()
    }
    pub fn statement(&self) -> ReEncStatement {
        let (c, h) = self.points();
        ReEncStatement::new::<Secp>(self.kind, &self.proof, &c, &h, &self.script, self.asset, &self.abf)
            .expect("layout")
    }
    /// The proven value `v = value - min_value`.
    pub fn v(&self) -> u64 {
        self.value - 1
    }
}

/// A P-521 output: Back-Maxwell proof in the `secp256k1-zkp` format with the KMAC128 expansion.
pub struct P521Output {
    pub value: u64,
    pub asset: [u8; 32],
    /// Seed of the asset blinder, carried by the range-proof message.
    pub sigma: [u8; 32],
    /// `hash_to_field(sigma)`.
    pub abf: p521::Scalar,
    pub blind: p521::Scalar,
    pub nonce: [u8; 32],
    pub gen_h: p521::ProjectivePoint,
    pub commitment: p521::ProjectivePoint,
    pub proof: Vec<u8>,
}

pub fn p521_output(value: u64, asset: [u8; 32]) -> P521Output {
    p521_output_seeded(value, asset, rand::random())
}

/// [`p521_output`] with reproducible randomness.
pub fn p521_output_seeded(value: u64, asset: [u8; 32], seed: u64) -> P521Output {
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(seed);
    loop {
        let mut sigma = [0u8; 32];
        rand::RngExt::fill(&mut rng, &mut sigma);
        let abf = crate::curve::p521_asset_blinder(&sigma);
        let blind = random_scalar_with::<P521>(&mut rng);
        let gen_h = P521::asset_generator(&asset) + p521::ProjectivePoint::GENERATOR * abf;
        let commitment = bmrp::commit::<P521>(value, &blind, &gen_h);
        let mut nonce = [0u8; 32];
        rand::RngExt::fill(&mut rng, &mut nonce);
        let o = Opening::<P521> {
            value,
            min_value: 1,
            min_bits: 52,
            blind,
            nonce,
            message: &[asset.to_vec(), sigma.to_vec()],
            extra: &SCRIPT,
        };
        if let Some(proof) = bmrp::sign::<P521>(Kind::Kmac128, &o, &commitment, &gen_h) {
            return P521Output {
                value,
                asset,
                sigma,
                abf,
                blind,
                nonce,
                gen_h,
                commitment,
                proof,
            };
        }
    }
}

impl P521Output {
    pub fn statement(&self) -> ReEncStatement {
        ReEncStatement::new::<P521>(
            Kind::Kmac128,
            &self.proof,
            &self.commitment,
            &self.gen_h,
            &SCRIPT,
            self.asset,
            &self.sigma,
        )
        .expect("layout")
    }
    pub fn v(&self) -> u64 {
        self.value - 1
    }
}

/// Integer balance of one asset: `sum ins = sum outs + fee`.
pub fn balance(c: &mut Ckt, ins: &[Vec<Bit>], outs: &[Vec<Bit>], fee: u64) {
    let mut lhs: Vec<Bit> = vec![];
    for v in ins {
        lhs = int::add(c, &lhs, v);
    }
    let mut rhs = int::int_public(fee as u128, 64);
    for v in outs {
        rhs = int::add(c, &rhs, v);
    }
    int::assert_int_eq(c, &lhs, &rhs, "balance");
}

/// Cost of the switch opening of one output.
pub fn opening_cost(st: &ReEncStatement, nonce: &[u8; 32], v: u64) -> (Cost, bool) {
    let mut c = Ckt::new();
    reenc::reenc_circuit(&mut c, st, nonce, v);
    (c.cost, c.ok())
}

/// Migration of `secp256k1` inputs into P-521 outputs of one asset.
pub fn migrate_secp(ins: &[LiquidOutput], outs: &[P521Output], fee: u64) -> (Cost, bool) {
    let mut c = Ckt::new();
    let vin: Vec<Vec<Bit>> = ins
        .iter()
        .map(|o| reenc::reenc_circuit(&mut c, &o.statement(), &o.nonce, o.v()))
        .collect();
    let vout: Vec<Vec<Bit>> = outs
        .iter()
        .map(|o| reenc::reenc_circuit(&mut c, &o.statement(), &o.nonce, o.v()))
        .collect();
    balance(&mut c, &vin, &vout, fee);
    (c.cost, c.ok())
}

/// A later migration of P-521 outputs (for example at a switch away from P-521).
pub fn migrate_p521(ins: &[P521Output], outs: &[P521Output], fee: u64) -> (Cost, bool) {
    let mut c = Ckt::new();
    let vin: Vec<Vec<Bit>> = ins
        .iter()
        .map(|o| reenc::reenc_circuit(&mut c, &o.statement(), &o.nonce, o.v()))
        .collect();
    let vout: Vec<Vec<Bit>> = outs
        .iter()
        .map(|o| reenc::reenc_circuit(&mut c, &o.statement(), &o.nonce, o.v()))
        .collect();
    balance(&mut c, &vin, &vout, fee);
    (c.cost, c.ok())
}
