//! The two groups the crate works in, behind one trait: `secp256k1` (Liquid today) and P-521.
//!
//! Range proofs serialize points the way `secp256k1-zkp` does: one sign byte and the x
//! coordinate.  On `secp256k1` the sign byte is `!is_square(y)` (`secp256k1_rangeproof_serialize_point`);
//! on P-521 it is the parity of y, as in compressed SEC1.  Challenges hash compressed SEC1 points.
use elliptic_curve::ff::PrimeField;
use elliptic_curve::group::Group;
use elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use num_bigint::BigUint;

pub trait CtCurve: 'static {
    type P: Group<Scalar = Self::S> + Copy + PartialEq + core::fmt::Debug;
    type S: PrimeField + Copy + core::fmt::Debug;
    const NAME: &'static str;
    /// Bytes of a scalar, and of an x coordinate.
    const SB: usize;
    /// Mask of the first byte of a value drawn for a scalar (P-521 keeps 521 bits).
    const TOP_MASK: u8;
    /// Range-proof version byte in front of the header: none for `secp256k1` (version 1, the
    /// format of `secp256k1-zkp`), `0x02` for P-521 (version 2, with the KMAC128 key expansion).
    const VERSION: Option<u8>;
    /// Range-proof serialization: sign byte and x coordinate.
    fn rp_ser(p: &Self::P) -> (u8, Vec<u8>);
    fn rp_de(sign: u8, x: &[u8]) -> Option<Self::P>;
    /// Compressed SEC1.
    fn ser_compressed(p: &Self::P) -> Vec<u8>;
    /// Unblinded asset generator.
    fn asset_generator(asset: &[u8; 32]) -> Self::P;
    /// The asset blinder for the 32-byte item that the range-proof message carries in ring 0,
    /// position 1: on `secp256k1` (version 1) the blinder itself, on P-521 (version 2) a seed
    /// `sigma` with `r_a = hash_to_field(sigma)`.  `None` if the item is not a valid blinder.
    fn asset_blinder(item: &[u8; 32]) -> Option<Self::S>;

    fn rp_bytes(p: &Self::P) -> Vec<u8> {
        let (s, x) = Self::rp_ser(p);
        let mut v = vec![s];
        v.extend(x);
        v
    }
    /// Big-endian bytes to a scalar; `None` if the value is not below the group order.
    fn scalar_from_be(b: &[u8]) -> Option<Self::S> {
        let mut r = <Self::S as PrimeField>::Repr::default();
        let n = r.as_ref().len();
        if b.len() > n && b[..b.len() - n].iter().any(|&x| x != 0) {
            return None;
        }
        let src = &b[b.len().saturating_sub(n)..];
        r.as_mut()[n - src.len()..].copy_from_slice(src);
        Option::from(Self::S::from_repr(r))
    }
    fn scalar_to_be(s: &Self::S) -> Vec<u8> {
        s.to_repr().as_ref().to_vec()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Secp;

fn secp_p() -> BigUint {
    BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16).unwrap()
}

fn be32(x: &BigUint) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut out = vec![0u8; 32 - b.len()];
    out.extend(b);
    out
}

fn is_square(y: &BigUint, p: &BigUint) -> bool {
    if y.bits() == 0 {
        return true;
    }
    y.modpow(&((p - 1u32) >> 1), p) == BigUint::from(1u32)
}

impl CtCurve for Secp {
    type P = k256::ProjectivePoint;
    type S = k256::Scalar;
    const NAME: &'static str = "secp256k1";
    const SB: usize = 32;
    const TOP_MASK: u8 = 0xff;
    const VERSION: Option<u8> = None;

    fn rp_ser(p: &Self::P) -> (u8, Vec<u8>) {
        let e = p.to_affine().to_sec1_point(false);
        let b = e.as_bytes();
        let y = BigUint::from_bytes_be(&b[33..65]);
        ((!is_square(&y, &secp_p())) as u8, b[1..33].to_vec())
    }

    fn rp_de(sign: u8, x: &[u8]) -> Option<Self::P> {
        let p = secp_p();
        let xx = BigUint::from_bytes_be(x);
        if x.len() != 32 || xx >= p || sign > 1 {
            return None;
        }
        let rhs = (xx.modpow(&BigUint::from(3u32), &p) + 7u32) % &p;
        let mut y = rhs.modpow(&((&p + 1u32) >> 2), &p);
        if (&y * &y) % &p != rhs {
            return None;
        }
        if !is_square(&y, &p) {
            y = &p - &y;
        }
        if sign == 1 {
            y = (&p - &y) % &p;
        }
        let mut enc = vec![4u8];
        enc.extend(be32(&xx));
        enc.extend(be32(&y));
        k256::AffinePoint::from_sec1_bytes(&enc)
            .ok()
            .map(k256::ProjectivePoint::from)
    }

    fn ser_compressed(p: &Self::P) -> Vec<u8> {
        p.to_affine().to_sec1_point(true).as_bytes().to_vec()
    }

    /// Liquid's own generator (`secp256k1_generator_generate`, via `secp256k1-zkp`).
    fn asset_generator(asset: &[u8; 32]) -> Self::P {
        let secp = secp256k1_zkp::Secp256k1::new();
        let g = secp256k1_zkp::Generator::new_unblinded(&secp, secp256k1_zkp::Tag::from(*asset)).serialize();
        Self::rp_de(g[0] & 1, &g[1..]).expect("generator")
    }
    fn asset_blinder(item: &[u8; 32]) -> Option<Self::S> {
        Self::scalar_from_be(item)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct P521;

pub const DST_ASSET_P521: &[u8] = b"Liquid-CT-P521-V0-asset-generator_P521_XMD:SHA-512_SSWU_RO_";
/// Domain separation tag of the asset blinder `r_a = hash_to_field(sigma)` of version 2.
pub const DST_BLINDER_P521: &[u8] = b"Liquid-CT-P521-V0-asset-blinder";

/// `hash_to_field` of RFC 9380 into the scalars of P-521: `expand_message_xmd` with SHA-512,
/// 98 bytes, reduced modulo the group order.
pub fn p521_asset_blinder(sigma: &[u8; 32]) -> p521::Scalar {
    use p521::elliptic_curve::consts::U98;
    p521::hash2curve::hash_to_scalar::<p521::NistP521, p521::hash2curve::ExpandMsgXmd<sha2::Sha512>, U98>(
        &[sigma],
        &[DST_BLINDER_P521],
    )
    .expect("expand_message_xmd")
}

impl CtCurve for P521 {
    type P = p521::ProjectivePoint;
    type S = p521::Scalar;
    const NAME: &'static str = "P-521";
    const SB: usize = 66;
    const TOP_MASK: u8 = 0x01;
    const VERSION: Option<u8> = Some(0x02);

    fn rp_ser(p: &Self::P) -> (u8, Vec<u8>) {
        let c = Self::ser_compressed(p);
        (c[0] - 2, c[1..].to_vec())
    }

    fn rp_de(sign: u8, x: &[u8]) -> Option<Self::P> {
        if sign > 1 || x.len() != 66 {
            return None;
        }
        let mut enc = vec![2 + sign];
        enc.extend_from_slice(x);
        p521::AffinePoint::from_sec1_bytes(&enc)
            .ok()
            .map(p521::ProjectivePoint::from)
    }

    fn ser_compressed(p: &Self::P) -> Vec<u8> {
        p.to_affine().to_sec1_point(true).as_bytes().to_vec()
    }

    fn asset_generator(asset: &[u8; 32]) -> Self::P {
        use p521::hash2curve::GroupDigest;
        p521::NistP521::hash_from_bytes(&[asset], &[DST_ASSET_P521]).expect("hash to curve")
    }
    fn asset_blinder(item: &[u8; 32]) -> Option<Self::S> {
        Some(p521_asset_blinder(item))
    }
}

/// A uniformly random scalar.
pub fn random_scalar<C: CtCurve>() -> C::S {
    <C::S as elliptic_curve::Field>::random(&mut rand::rng())
}

/// A uniformly random scalar from the given generator.
pub fn random_scalar_with<C: CtCurve>(rng: &mut rand::rngs::StdRng) -> C::S {
    <C::S as elliptic_curve::Field>::random(rng)
}

/// The `secp256k1-zkp` serialization of a commitment (`0x08`/`0x09`) or generator (`0x0a`/`0x0b`)
/// as a point.
pub fn secp_from_elements(ser: &[u8; 33]) -> k256::ProjectivePoint {
    Secp::rp_de(ser[0] & 1, &ser[1..]).expect("valid point")
}
