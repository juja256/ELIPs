//! Full verification by re-encryption, `Verify_full,ReEnc`: the switch opening of an output whose
//! range proof is a Back-Maxwell proof in the `secp256k1-zkp` format, without group arithmetic in
//! the circuit.
//!
//! The range proof is an encryption of its message under key material derived from the seed
//! `eta`: at every position that is not the true one the response is `pad ^ message`, and at the
//! true one the Borromean nonce is.  The predicate re-encrypts the message for the claimed digits
//! and compares.
//!
//! Witness: the seed `eta` and the digits of the amount.  Public: the responses of the proof, the
//! challenges of ring 0, the tail `ser(C) || ser(H) || header`, and the revealed asset id and asset
//! blinder.  The circuit computes the key material from `eta` and checks
//!
//! * at every position that is not true under the claimed digits, that the response equals
//!   `pad ^ message`, where the message holds the asset id and blinder in ring 0 and the amount
//!   encoding in the last ring;
//! * at the claimed true position `d` of ring 0, that the Borromean nonce is the encrypted
//!   message: `s_{0,d} + e_{0,d} x_0 = pad_{0,d} ^ message_{0,d}` modulo the group order, with the
//!   blinder `x_0` from the key material.  This is the only modular arithmetic.
//!
//! Outside the circuit the verifier checks, on public data, that the proof is valid (which includes
//! that no `C_i - j B^i H` is the point at infinity) and that `C_A = H_A + s_A G`.
//!
//! Both extra checks are needed.  Without the infinity check a creator who sets `C_i = d B^i H`
//! (blinder 0) makes the true response free and can satisfy the predicate for every digit of that
//! ring.  Without the nonce check the message in the true position of ring 0 is never checked: a
//! creator whose true digit there is 1 can write another asset id (say L-BTC) into position 0 and
//! later open the output as that asset, because the asset blinder in position 1 is free and
//! `C_A = H_A + r G` has a solution after a break of discrete logarithms.
use crate::bmrp::{self, value_index};
use crate::circuit::{Bit, Byte, Ckt, flatten, xor_bytes};
use crate::curve::CtCurve;
use crate::gadgets::int;
use crate::genrand::{self, KeyCircuit, Kind};
use elliptic_curve::Field;
use num_bigint::BigUint;

/// Public input of the switch opening.
#[derive(Clone)]
pub struct ReEncStatement {
    pub kind: Kind,
    pub sb: usize,
    pub top_mask: u8,
    pub rsizes: Vec<usize>,
    pub s: Vec<Vec<Vec<u8>>>,
    pub tail: Vec<u8>,
    pub asset: [u8; 32],
    /// The message item of ring 0, position 1 (32 bytes): the asset blinder on `secp256k1`
    /// (version 1), the seed `sigma` of the asset blinder on P-521 (version 2).
    pub abf: Vec<u8>,
    pub min_value: u64,
    /// Challenges entering the positions of ring 0, `sb` bytes each.
    pub e0: Vec<Vec<u8>>,
    /// Group order, `sb` bytes.
    pub order: Vec<u8>,
    /// Check the Borromean nonce of the true position of ring 0.  Always on in a real switch; the
    /// tests turn it off to show the attacks it stops.
    pub nonce_check: bool,
}

impl ReEncStatement {
    pub fn new<C: CtCurve>(
        kind: Kind,
        proof: &[u8],
        commit: &C::P,
        gen_h: &C::P,
        extra: &[u8],
        asset: [u8; 32],
        blinder_item: &[u8; 32],
    ) -> Option<Self> {
        let lay = bmrp::parse_layout::<C>(proof)?;
        let e0 = bmrp::ring0_challenges::<C>(proof, commit, gen_h, extra)?
            .iter()
            .map(C::scalar_to_be)
            .collect();
        let order = num_bigint::BigUint::from_bytes_be(&C::scalar_to_be(&-C::S::ONE)) + 1u32;
        let mut order = order.to_bytes_be();
        while order.len() < C::SB {
            order.insert(0, 0);
        }
        Some(ReEncStatement {
            kind,
            sb: C::SB,
            top_mask: C::TOP_MASK,
            tail: bmrp::tail::<C>(commit, gen_h, &lay.header),
            rsizes: lay.rsizes,
            s: lay.s,
            asset,
            abf: blinder_item.to_vec(),
            min_value: lay.min_value,
            e0,
            order,
            nonce_check: true,
        })
    }

    pub fn rings(&self) -> usize {
        self.rsizes.len()
    }

    /// Expected message at a slot, given the proven value `v`.
    fn message(&self, ring: usize, pos: usize, v: u64) -> Vec<u8> {
        let mut m = vec![0u8; self.sb];
        let last = self.rings() - 1;
        let place = |m: &mut Vec<u8>, item: &[u8]| {
            let n = m.len();
            m[n - item.len()..].copy_from_slice(item);
        };
        if ring == 0 && pos == 0 {
            place(&mut m, &self.asset);
        } else if ring == 0 && pos == 1 {
            place(&mut m, &self.abf);
        }
        let d = ((v >> (2 * last)) & 3) as usize;
        if ring == last && pos == value_index(self.rsizes[last], d) {
            place(&mut m, &bmrp::value_slot(v));
        }
        m
    }
}

/// The predicate natively, dispatching on the scalar size of the statement.
pub fn reenc_native_for(st: &ReEncStatement, nonce: &[u8; 32], v: u64) -> bool {
    match st.sb {
        32 => reenc_native::<crate::curve::Secp>(st, nonce, v),
        _ => reenc_native::<crate::curve::P521>(st, nonce, v),
    }
}

/// The predicate natively, for tests.
pub fn reenc_native<C: CtCurve>(st: &ReEncStatement, nonce: &[u8; 32], v: u64) -> bool {
    let rings = st.rings();
    if v >> (2 * rings).min(63) != 0 && 2 * rings < 64 {
        return false;
    }
    let prep = vec![vec![0u8; st.sb]; rings * 4];
    let Some(km) = genrand::key_material::<C>(st.kind, nonce, &st.tail, &st.rsizes, &prep) else {
        return false;
    };
    let mut n = 0;
    for i in 0..rings {
        let d = ((v >> (2 * i)) & 3) as usize;
        if d >= st.rsizes[i] {
            return false;
        }
        for j in 0..st.rsizes[i] {
            if j != d {
                let m = st.message(i, j, v);
                let want: Vec<u8> = km.pads[n].iter().zip(&m).map(|(a, b)| a ^ b).collect();
                if want != st.s[i][j] {
                    return false;
                }
            }
            n += 1;
        }
    }
    if st.nonce_check {
        let d = (v & 3) as usize;
        let z: Vec<u8> = km.pads[d].iter().zip(st.message(0, d, v)).map(|(a, b)| a ^ b).collect();
        let (Some(s), Some(e), Some(k)) = (
            C::scalar_from_be(&st.s[0][d]),
            C::scalar_from_be(&st.e0[d]),
            C::scalar_from_be(&z),
        ) else {
            return false;
        };
        if s + e * km.sec[0] != k {
            return false;
        }
    }
    true
}

/// The public checks outside the circuit: the range proof verifies and the revealed asset opens
/// the asset commitment with the blinder that the revealed item gives.
pub fn native_checks<C: CtCurve>(
    proof: &[u8],
    commit: &C::P,
    gen_h: &C::P,
    extra: &[u8],
    asset: &[u8; 32],
    blinder_item: &[u8; 32],
) -> bool {
    use elliptic_curve::group::Group;
    let Some(abf) = C::asset_blinder(blinder_item) else {
        return false;
    };
    bmrp::verify::<C>(proof, commit, gen_h, extra).is_some()
        && *gen_h == C::asset_generator(asset) + C::P::generator() * abf
}

/// The circuit.  Returns `min_value + v` as secret bits.
pub fn reenc_circuit(c: &mut Ckt, st: &ReEncStatement, nonce: &[u8; 32], v: u64) -> Vec<Bit> {
    let rings = st.rings();
    let sb = st.sb;
    let nonce_w = c.secret_bits(nonce);
    let digit_bits: Vec<Bit> = (0..2 * rings).map(|k| Bit::Sec(k < 64 && (v >> k) & 1 == 1)).collect();
    for i in 0..rings {
        if st.rsizes[i] == 2 {
            c.assert_zero(digit_bits[2 * i + 1], "digit out of ring");
        }
    }
    let key = genrand::key_circuit(c, st.kind, &nonce_w, &st.tail, &st.rsizes, sb, st.top_mask);
    let pads = &key.pads;
    // One-hot selectors sel[i][j] = (d_i == j): two ANDs per ring of four.
    let sel: Vec<Vec<Bit>> = (0..rings)
        .map(|i| {
            let (b0, b1) = (digit_bits[2 * i], digit_bits[2 * i + 1]);
            let n0 = c.not(b0);
            let n1 = c.not(b1);
            let s3 = c.and(b0, b1);
            let s0 = c.and(n0, n1);
            let s1 = c.xor(b0, s3);
            let s2 = c.xor(b1, s3);
            [s0, s1, s2, s3][..st.rsizes[i]].to_vec()
        })
        .collect();
    // Amount encoding with the secret v, right-aligned in the slot.
    let vbytes: Vec<Byte> = (0..8)
        .map(|byte| {
            Byte(std::array::from_fn(|bit| {
                let k = 8 * (7 - byte) + bit;
                if k < 2 * rings { digit_bits[k] } else { Bit::ZERO }
            }))
        })
        .collect();
    let mut enc: Vec<Byte> = vec![Byte::public(0); sb - 32];
    enc.push(Byte::public(0x80));
    enc.extend((0..7).map(|_| Byte::public(0)));
    for _ in 0..3 {
        enc.extend_from_slice(&vbytes);
    }
    let right = |c: &mut Ckt, item: &[u8]| {
        let mut m = vec![0u8; sb - item.len()];
        m.extend_from_slice(item);
        c.public_bits(&m)
    };
    let asset = right(c, &st.asset);
    let abf = right(c, &st.abf);
    let last = rings - 1;
    let r = st.rsizes[last];
    for i in 0..rings {
        for j in 0..st.rsizes[i] {
            let s = c.public_bits(&st.s[i][j]);
            let base = xor_bytes(c, &pads[i][j], &s);
            let base = match (i, j) {
                (0, 0) => xor_bytes(c, &base, &asset),
                (0, 1) => xor_bytes(c, &base, &abf),
                _ => base,
            };
            let not_true = c.not(sel[i][j]);
            if i == last && r > 1 && (j == r - 1 || j == r - 2) {
                // Slot r-1 holds the amount unless it is the true position; then slot r-2 does.
                let with_v = xor_bytes(c, &base, &enc);
                let (cond_v, cond_plain) = if j == r - 1 {
                    (not_true, Bit::ZERO)
                } else {
                    let top = sel[i][r - 1];
                    let not_top = c.not(top);
                    let plain = c.and(not_true, not_top);
                    (top, plain)
                };
                for (bv, bp) in flatten(&with_v).into_iter().zip(flatten(&base)) {
                    c.assert_and_zero(cond_v, bv, "amount slot mismatch");
                    c.assert_and_zero(cond_plain, bp, "pad mismatch in last ring");
                }
            } else {
                for b in flatten(&base) {
                    c.assert_and_zero(not_true, b, "pad mismatch");
                }
            }
        }
    }
    if st.nonce_check {
        ring0_nonce_check(c, st, &key, &sel[0], &asset, &abf);
    }
    int::add(c, &digit_bits, &int::int_public(st.min_value as u128, 64))
}

/// `s_{0,d} + e_{0,d} x_0 = pad_{0,d} ^ message_{0,d}` modulo the group order `q`, at the claimed
/// true position `d` of ring 0.  The prover supplies the quotient `h`, and the circuit checks
/// `s + e x_0 + h c = z + h 2^w` over the integers, where `q = 2^w - c`.  Selecting `s`, `e` and
/// the message is free (public values times one-hot selectors); the cost is selecting the pad,
/// the product `e x_0`, and `h c`.
fn ring0_nonce_check(c: &mut Ckt, st: &ReEncStatement, key: &KeyCircuit, sel: &[Bit], asset: &[Byte], abf: &[Byte]) {
    let sb = st.sb;
    let width = 8 * sb;
    let mut z_sel = vec![Bit::ZERO; width];
    let mut s_sel = vec![Bit::ZERO; width];
    let mut e_sel = vec![Bit::ZERO; width];
    for (j, &sj) in sel.iter().enumerate() {
        let msg: Vec<Byte> = match j {
            0 => asset.to_vec(),
            1 => abf.to_vec(),
            _ => vec![Byte::public(0); sb],
        };
        let z = int::int_from_be(&xor_bytes(c, &key.pads[0][j], &msg));
        let s = int::int_from_be(&c.public_bits(&st.s[0][j]));
        let e = int::int_from_be(&c.public_bits(&st.e0[j]));
        for k in 0..width {
            let t = c.and(sj, z[k]);
            z_sel[k] = c.xor(z_sel[k], t);
            let t = c.and(sj, s[k]);
            s_sel[k] = c.xor(s_sel[k], t);
            let t = c.and(sj, e[k]);
            e_sel[k] = c.xor(e_sel[k], t);
        }
    }
    let x0 = int::int_from_be(&key.x0);
    let q = BigUint::from_bytes_be(&st.order);
    let w = q.bits() as usize;
    let cq = (BigUint::from(1u32) << w) - &q;
    let lhs_val = int::int_val_big(&s_sel) + int::int_val_big(&e_sel) * int::int_val_big(&x0);
    let h = int::int_secret_big(&(lhs_val / &q), 260);
    let prod = int::mul(c, &x0, &e_sel);
    let lhs = int::add(c, &s_sel, &prod);
    let hc = int::mul_public(c, &h, &cq);
    let lhs = int::add(c, &lhs, &hc);
    let rhs = int::add(c, &z_sel, &int::shl(&h, w));
    int::assert_int_eq(c, &lhs, &rhs, "ring-0 nonce mismatch");
}
