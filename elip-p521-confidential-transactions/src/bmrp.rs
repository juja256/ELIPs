//! Back-Maxwell range proofs in the format of `secp256k1-zkp`, over any [`CtCurve`], with a
//! selectable key expansion ([`crate::genrand::Kind`]).
//!
//! On `secp256k1` with [`Kind::Rfc6979`] this reproduces `secp256k1_rangeproof_sign` byte for byte,
//! and `secp256k1_rangeproof_verify` accepts the proofs for every key expansion, since verification
//! never looks at how the prover chose its values.  On P-521 it is the proof of the ELIP draft:
//! 66-byte scalars and x coordinates, the y parity as sign bit, and Borromean challenges that are
//! 256-bit SHA-256 outputs (always below the order).
//!
//! Only exponent 0 is implemented.  Message items (asset id, asset blinder) and the amount
//! encoding `0x80 || 0^7 || v || v || v` are placed right-aligned in their slots, which on
//! `secp256k1` is exactly what `secp256k1-zkp` does.
use crate::curve::CtCurve;
use crate::genrand::{self, Kind};
use elliptic_curve::Field;
use elliptic_curve::group::Group;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct Params {
    pub rings: usize,
    pub rsizes: Vec<usize>,
    pub mantissa: usize,
    pub min_value: u64,
    pub header: Vec<u8>,
}

/// `secp256k1_range_proveparams` for exponent 0.  Returns the parameters, the proven value
/// `v = value - min_value` and the true index of every ring.
pub fn prove_params<C: CtCurve>(value: u64, min_value: u64, min_bits: usize) -> Option<(Params, u64, Vec<usize>)> {
    if min_value > value || min_bits > 64 {
        return None;
    }
    let v = value - min_value;
    let max_bits = if min_value != 0 {
        min_value.leading_zeros() as usize
    } else {
        64
    };
    let min_bits = min_bits.min(max_bits);
    let mut mantissa = if v == 0 { 1 } else { 64 - v.leading_zeros() as usize };
    mantissa = mantissa.max(min_bits);
    let rings = (mantissa + 1) >> 1;
    let rsizes = rsizes_of(mantissa);
    let secidx = (0..rings).map(|i| ((v >> (2 * i)) & 3) as usize).collect();
    let mut header: Vec<u8> = C::VERSION.into_iter().collect();
    header.extend_from_slice(&[64u8 | if min_value != 0 { 32 } else { 0 }, (mantissa - 1) as u8]);
    if min_value != 0 {
        header.extend_from_slice(&min_value.to_be_bytes());
    }
    Some((
        Params {
            rings,
            rsizes,
            mantissa,
            min_value,
            header,
        },
        v,
        secidx,
    ))
}

fn rsizes_of(mantissa: usize) -> Vec<usize> {
    let rings = (mantissa + 1) >> 1;
    (0..rings)
        .map(|i| {
            if i < rings - 1 || mantissa.is_multiple_of(2) {
                4
            } else {
                2
            }
        })
        .collect()
}

/// `0x80 || 0^7 || v || v || v`.
pub fn value_slot(v: u64) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[0] = 0x80;
    for k in 0..3 {
        t[8 + 8 * k..16 + 8 * k].copy_from_slice(&v.to_be_bytes());
    }
    t
}

fn place(prep: &mut [Vec<u8>], slot: usize, item: &[u8]) {
    let sb = prep[slot].len();
    assert!(item.len() <= sb);
    prep[slot][sb - item.len()..].copy_from_slice(item);
}

/// The slot of the amount encoding in the last ring: the highest position that is not the true one.
pub fn value_index(last_size: usize, last_digit: usize) -> usize {
    let idx = last_size - 1;
    if last_digit == idx { idx - 1 } else { idx }
}

/// `ser(C) || ser(H) || header`: everything the key expansion takes besides the seed.
pub fn tail<C: CtCurve>(commit: &C::P, gen_h: &C::P, header: &[u8]) -> Vec<u8> {
    let mut t = C::rp_bytes(commit);
    t.extend(C::rp_bytes(gen_h));
    t.extend_from_slice(header);
    t
}

/// `H * 4^i` for every ring.
fn ring_bases<C: CtCurve>(gen_h: &C::P, rings: usize) -> Vec<C::P> {
    let mut out = Vec::with_capacity(rings);
    let mut b = *gen_h;
    for _ in 0..rings {
        out.push(b);
        b = b.double().double();
    }
    out
}

fn expand<C: CtCurve>(subs: &[C::P], bases: &[C::P], rsizes: &[usize]) -> Vec<Vec<C::P>> {
    subs.iter()
        .zip(bases)
        .zip(rsizes)
        .map(|((c, b), &r)| {
            let mut v = vec![*c];
            for j in 1..r {
                v.push(v[j - 1] - b);
            }
            v
        })
        .collect()
}

fn bhash(prev: &[u8], m: &[u8; 32], i: usize, j: usize) -> [u8; 32] {
    Sha256::new()
        .chain_update(prev)
        .chain_update(m)
        .chain_update((i as u32).to_be_bytes())
        .chain_update((j as u32).to_be_bytes())
        .finalize()
        .into()
}

fn hscalar<C: CtCurve>(h: &[u8; 32]) -> Option<C::S> {
    let s = C::scalar_from_be(h)?;
    (!bool::from(s.is_zero())).then_some(s)
}

/// What the prover knows.
pub struct Opening<'a, C: CtCurve> {
    pub value: u64,
    pub min_value: u64,
    pub min_bits: usize,
    pub blind: C::S,
    pub nonce: [u8; 32],
    /// Items placed right-aligned in slots 0, 1, ...: the asset id and the asset blinder.
    pub message: &'a [Vec<u8>],
    /// Extra commitment, the scriptPubKey in Elements.
    pub extra: &'a [u8],
}

/// `secp256k1_rangeproof_sign` with the key expansion `kind`.
pub fn sign<C: CtCurve>(kind: Kind, o: &Opening<C>, commit: &C::P, gen_h: &C::P) -> Option<Vec<u8>> {
    let (p, v, secidx) = prove_params::<C>(o.value, o.min_value, o.min_bits)?;
    if C::VERSION.is_some() && p.rings < 2 {
        // Version 2 requires at least two rings, so that ring 0 carries the asset message.
        return None;
    }
    let mut prep = vec![vec![0u8; C::SB]; p.rings * 4];
    for (k, item) in o.message.iter().enumerate() {
        place(&mut prep, k, item);
    }
    let last = p.rings - 1;
    if p.rsizes[last] > 1 {
        place(
            &mut prep,
            4 * last + value_index(p.rsizes[last], secidx[last]),
            &value_slot(v),
        );
    }
    let km = genrand::key_material::<C>(kind, &o.nonce, &tail::<C>(commit, gen_h, &p.header), &p.rsizes, &prep)?;
    if !km.ok {
        return None;
    }
    let mut sec = km.sec;
    let k: Vec<C::S> = (0..p.rings).map(|i| km.s[4 * i + secidx[i]]).collect();
    sec[last] += o.blind;
    if bool::from(sec[last].is_zero()) {
        return None;
    }
    sign_raw::<C>(&p, commit, gen_h, &sec, km.s, &k, &secidx, o.extra)
}

/// The proof for given blinders `sec` (summing to the commitment's blinder), responses `s` (the
/// entries at true indexes are overwritten) and nonces `k`.  Exposed so that tests can build
/// malformed proofs.
#[allow(clippy::too_many_arguments)]
pub fn sign_raw<C: CtCurve>(
    p: &Params,
    commit: &C::P,
    gen_h: &C::P,
    sec: &[C::S],
    mut s: Vec<C::S>,
    k: &[C::S],
    secidx: &[usize],
    extra: &[u8],
) -> Option<Vec<u8>> {
    let g = C::P::generator();
    let bases = ring_bases::<C>(gen_h, p.rings);
    let mut hm = Sha256::new();
    hm.update(C::rp_bytes(commit));
    hm.update(C::rp_bytes(gen_h));
    hm.update(&p.header);
    let mut signs = vec![0u8; (p.rings + 6) >> 3];
    let mut xs = Vec::new();
    let mut subs = Vec::with_capacity(p.rings);
    for i in 0..p.rings {
        let ci = g * sec[i] + bases[i] * C::S::from(secidx[i] as u64);
        if bool::from(ci.is_identity()) {
            return None;
        }
        if i + 1 < p.rings {
            let (sg, x) = C::rp_ser(&ci);
            hm.update([sg]);
            hm.update(&x);
            signs[i >> 3] |= sg << (i & 7);
            xs.extend(x);
        }
        subs.push(ci);
    }
    hm.update(extra);
    let m: [u8; 32] = hm.finalize().into();
    let pubs = expand::<C>(&subs, &bases, &p.rsizes);
    // Borromean signing (secp256k1_borromean_sign).
    let mut he0 = Sha256::new();
    let mut count = 0;
    for i in 0..p.rings {
        let mut r = g * k[i];
        if bool::from(r.is_identity()) {
            return None;
        }
        let mut tmp = C::ser_compressed(&r);
        for j in secidx[i] + 1..p.rsizes[i] {
            let e = hscalar::<C>(&bhash(&tmp, &m, i, j))?;
            r = pubs[i][j] * e + g * s[count + j];
            if bool::from(r.is_identity()) {
                return None;
            }
            tmp = C::ser_compressed(&r);
        }
        he0.update(&tmp);
        count += p.rsizes[i];
    }
    he0.update(m);
    let e0: [u8; 32] = he0.finalize().into();
    count = 0;
    for i in 0..p.rings {
        let mut e = hscalar::<C>(&bhash(&e0, &m, i, 0))?;
        for j in 0..secidx[i] {
            let r = pubs[i][j] * e + g * s[count + j];
            if bool::from(r.is_identity()) {
                return None;
            }
            e = hscalar::<C>(&bhash(&C::ser_compressed(&r), &m, i, j + 1))?;
        }
        let st = k[i] - e * sec[i];
        if bool::from(st.is_zero()) {
            return None;
        }
        s[count + secidx[i]] = st;
        count += p.rsizes[i];
    }
    let mut proof = p.header.clone();
    proof.extend(signs);
    proof.extend(xs);
    proof.extend(e0);
    for x in &s {
        proof.extend(C::scalar_to_be(x));
    }
    Some(proof)
}

/// The byte layout of a proof, without any group operation.
#[derive(Clone, Debug)]
pub struct Layout {
    pub header: Vec<u8>,
    pub min_value: u64,
    pub mantissa: usize,
    pub rsizes: Vec<usize>,
    pub signs_off: usize,
    pub xs_off: usize,
    pub e0_off: usize,
    /// Responses `[ring][position]`, big-endian, `sb` bytes each.
    pub s: Vec<Vec<Vec<u8>>>,
}

impl Layout {
    pub fn rings(&self) -> usize {
        self.rsizes.len()
    }
}

/// Parses the header, including the version byte of the curve if it has one, and splits the
/// proof (exponent 0 only).
pub fn parse_layout<C: CtCurve>(proof: &[u8]) -> Option<Layout> {
    let sb = C::SB;
    let mut off = 0;
    if let Some(v) = C::VERSION {
        if *proof.first()? != v {
            return None;
        }
        off = 1;
    }
    let flags = *proof.get(off)?;
    if flags & 128 != 0 || flags & 64 == 0 || flags & 31 != 0 {
        return None;
    }
    let mantissa = *proof.get(off + 1)? as usize + 1;
    if mantissa > 64 {
        return None;
    }
    off += 2;
    let mut min_value = 0;
    if flags & 32 != 0 {
        min_value = u64::from_be_bytes(proof.get(off..off + 8)?.try_into().ok()?);
        off += 8;
    }
    let header = proof[..off].to_vec();
    let rsizes = rsizes_of(mantissa);
    let rings = rsizes.len();
    if C::VERSION.is_some() && rings < 2 {
        // Version 2: exponent 0 (checked above) and at least two rings.
        return None;
    }
    let signs_off = off;
    off += (rings + 6) >> 3;
    let xs_off = off;
    off += (rings - 1) * sb;
    let e0_off = off;
    off += 32;
    let mut s = Vec::with_capacity(rings);
    for &r in &rsizes {
        let mut ring = Vec::with_capacity(r);
        for _ in 0..r {
            ring.push(proof.get(off..off + sb)?.to_vec());
            off += sb;
        }
        s.push(ring);
    }
    (off == proof.len()).then_some(Layout {
        header,
        min_value,
        mantissa,
        rsizes,
        signs_off,
        xs_off,
        e0_off,
        s,
    })
}

/// Result of a successful verification.
pub struct Verified<C: CtCurve> {
    pub layout: Layout,
    pub min_value: u64,
    pub max_value: u64,
    /// Challenge entering every position.
    pub ev: Vec<C::S>,
    pub s: Vec<C::S>,
    /// Sub-commitments `C_0 .. C_{n-1}` (the last one derived).
    pub subs: Vec<C::P>,
}

/// `secp256k1_rangeproof_verify`.  Like `secp256k1_borromean_verify` it rejects a proof in which
/// some `C_i - j B^i H` is the point at infinity.
pub fn verify<C: CtCurve>(proof: &[u8], commit: &C::P, gen_h: &C::P, extra: &[u8]) -> Option<Verified<C>> {
    let lay = parse_layout::<C>(proof)?;
    let rings = lay.rings();
    let g = C::P::generator();
    if (rings - 1) & 7 != 0 && (proof[lay.xs_off - 1] >> ((rings - 1) & 7)) != 0 {
        return None;
    }
    let mut hm = Sha256::new();
    hm.update(C::rp_bytes(commit));
    hm.update(C::rp_bytes(gen_h));
    hm.update(&lay.header);
    let mut acc = *gen_h * C::S::from(lay.min_value);
    let mut subs = Vec::with_capacity(rings);
    for i in 0..rings - 1 {
        let sg = (proof[lay.signs_off + (i >> 3)] >> (i & 7)) & 1;
        let x = &proof[lay.xs_off + i * C::SB..lay.xs_off + (i + 1) * C::SB];
        let c = C::rp_de(sg, x)?;
        hm.update([sg]);
        hm.update(x);
        acc += c;
        subs.push(c);
    }
    let last = *commit - acc;
    if bool::from(last.is_identity()) {
        return None;
    }
    subs.push(last);
    let bases = ring_bases::<C>(gen_h, rings);
    let pubs = expand::<C>(&subs, &bases, &lay.rsizes);
    let e0: [u8; 32] = proof[lay.e0_off..lay.e0_off + 32].try_into().ok()?;
    let s: Vec<C::S> = lay
        .s
        .iter()
        .flatten()
        .map(|b| C::scalar_from_be(b))
        .collect::<Option<_>>()?;
    hm.update(extra);
    let m: [u8; 32] = hm.finalize().into();
    let mut he0 = Sha256::new();
    let mut ev = Vec::with_capacity(s.len());
    let mut count = 0;
    for i in 0..rings {
        let mut e = C::scalar_from_be(&bhash(&e0, &m, i, 0))?;
        for j in 0..lay.rsizes[i] {
            if bool::from(s[count].is_zero()) || bool::from(e.is_zero()) || bool::from(pubs[i][j].is_identity()) {
                return None;
            }
            ev.push(e);
            let r = pubs[i][j] * e + g * s[count];
            if bool::from(r.is_identity()) {
                return None;
            }
            let tmp = C::ser_compressed(&r);
            if j + 1 != lay.rsizes[i] {
                e = C::scalar_from_be(&bhash(&tmp, &m, i, j + 1))?;
            } else {
                he0.update(&tmp);
            }
            count += 1;
        }
    }
    he0.update(m);
    let check: [u8; 32] = he0.finalize().into();
    if check != e0 {
        return None;
    }
    let max_value = (u64::MAX >> (64 - lay.mantissa)).checked_add(lay.min_value)?;
    Some(Verified {
        min_value: lay.min_value,
        max_value,
        ev,
        s,
        subs,
        layout: lay,
    })
}

/// The challenges entering the positions of ring 0, as verification computes them.  Unlike
/// [`verify`] this needs no other ring, so it also works on proofs that verification rejects.
pub fn ring0_challenges<C: CtCurve>(proof: &[u8], commit: &C::P, gen_h: &C::P, extra: &[u8]) -> Option<Vec<C::S>> {
    let lay = parse_layout::<C>(proof)?;
    let rings = lay.rings();
    if rings < 2 {
        return None;
    }
    let g = C::P::generator();
    let mut hm = Sha256::new();
    hm.update(C::rp_bytes(commit));
    hm.update(C::rp_bytes(gen_h));
    hm.update(&lay.header);
    let mut c0 = None;
    for i in 0..rings - 1 {
        let sg = (proof[lay.signs_off + (i >> 3)] >> (i & 7)) & 1;
        let x = &proof[lay.xs_off + i * C::SB..lay.xs_off + (i + 1) * C::SB];
        if i == 0 {
            c0 = Some(C::rp_de(sg, x)?);
        }
        hm.update([sg]);
        hm.update(x);
    }
    hm.update(extra);
    let m: [u8; 32] = hm.finalize().into();
    let e0: [u8; 32] = proof[lay.e0_off..lay.e0_off + 32].try_into().ok()?;
    let pubs = expand::<C>(&[c0?], &ring_bases::<C>(gen_h, 1), &lay.rsizes[..1]);
    let mut e = C::scalar_from_be(&bhash(&e0, &m, 0, 0))?;
    let mut out = Vec::with_capacity(lay.rsizes[0]);
    for j in 0..lay.rsizes[0] {
        out.push(e);
        if j + 1 < lay.rsizes[0] {
            let r = pubs[0][j] * e + g * C::scalar_from_be(&lay.s[0][j])?;
            e = C::scalar_from_be(&bhash(&C::ser_compressed(&r), &m, 0, j + 1))?;
        }
    }
    Some(out)
}

/// What the recipient recovers.
#[derive(Debug, PartialEq, Eq)]
pub struct Rewound<S> {
    pub value: u64,
    pub blind: S,
    /// Contents of slots 0 and 1 (asset id and asset blinder, right-aligned).
    pub message: [Vec<u8>; 2],
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// `secp256k1_rangeproof_rewind`, including the final check of the Pedersen commitment.
pub fn rewind<C: CtCurve>(
    kind: Kind,
    proof: &[u8],
    commit: &C::P,
    gen_h: &C::P,
    nonce: &[u8; 32],
    extra: &[u8],
) -> Option<Rewound<C::S>> {
    let ver = verify::<C>(proof, commit, gen_h, extra)?;
    let lay = &ver.layout;
    let rings = lay.rings();
    let last = rings - 1;
    let prep = vec![vec![0u8; C::SB]; rings * 4];
    let km = genrand::key_material::<C>(kind, nonce, &tail::<C>(commit, gen_h, &lay.header), &lay.rsizes, &prep)?;
    let off_last = 4 * last;
    let rl = lay.rsizes[last];
    let mut found = None;
    for j in 0..2.min(rl) {
        let idx = off_last + rl - 1 - j;
        let tmp = xor(&C::scalar_to_be(&ver.s[idx]), &km.pads[idx]);
        let (pre, t) = tmp.split_at(C::SB - 32);
        if pre.iter().all(|&b| b == 0) && t[0] & 0x80 != 0 && t[16..24] == t[24..32] && t[8..16] == t[16..24] {
            found = Some((j, u64::from_be_bytes(t[24..32].try_into().unwrap())));
            break;
        }
    }
    let (j, v) = found?;
    let skip1 = rl - 1 - j;
    let skip2 = ((v >> (2 * last)) & 3) as usize;
    if skip1 == skip2 {
        return None;
    }
    let t = off_last + skip2;
    let k = C::scalar_from_be(&km.pads[t])?;
    let x = (k - ver.s[t]) * Option::<C::S>::from(ver.ev[t].invert())?;
    let blind = x - km.sec[last];
    let d0 = (v & 3) as usize;
    let message = std::array::from_fn(|pos| {
        let val = if pos == d0 {
            ver.s[pos] + ver.ev[pos] * km.sec[0]
        } else {
            ver.s[pos]
        };
        xor(&C::scalar_to_be(&val), &km.pads[pos])
    });
    let value = ver.min_value.checked_add(v)?;
    if *commit != *gen_h * C::S::from(value) + C::P::generator() * blind {
        return None;
    }
    Some(Rewound { value, blind, message })
}

/// A Pedersen commitment `v H + r G`.
pub fn commit<C: CtCurve>(value: u64, blind: &C::S, gen_h: &C::P) -> C::P {
    *gen_h * C::S::from(value) + C::P::generator() * blind
}

/// Serialized size of a proof with `rings` rings of 4 and a minimum value.
pub fn proof_len<C: CtCurve>(rings: usize) -> usize {
    let sb = C::SB;
    C::VERSION.map_or(0, |_| 1) + 10 + ((rings + 6) >> 3) + (rings - 1) * sb + 32 + 4 * rings * sb
}
