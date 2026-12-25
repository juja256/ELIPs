use ct_p521::circuit::{Ckt, bytes_val};
use ct_p521::gadgets::{hmac_drbg::Rfc6979, keccak, sha256};
use ct_p521::native;

fn rnd(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).rotate_left(3))
        .collect()
}

#[test]
fn sha256_matches_reference() {
    for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 128, 200] {
        let m = rnd(len, len as u8);
        let mut c = Ckt::new();
        let w = c.secret_bits(&m);
        let d = sha256::sha256(&mut c, &w);
        assert_eq!(bytes_val(&d), native::sha256(&m).to_vec(), "len {len}");
    }
}

#[test]
fn public_data_is_free() {
    let mut c = Ckt::new();
    let w = c.public_bits(&[9u8; 100]);
    sha256::sha256(&mut c, &w);
    assert_eq!(c.cost.and, 0);
}

#[test]
fn rfc6979_matches_reference() {
    let seed = rnd(108, 5);
    let mut c = Ckt::new();
    let s = c.secret_bits(&seed);
    let mut g = Rfc6979::new(&mut c, &s);
    let mut n = native::Rfc6979::new(&seed);
    for len in [32usize, 66, 32, 100] {
        assert_eq!(bytes_val(&g.generate_n(&mut c, len)), n.generate_n(len));
    }
}

/// SP 800-185 KMAC sample #1 and #2 (KMAC128, 32-byte output).
#[test]
fn kmac128_nist_samples() {
    let key: Vec<u8> = (0x40..0x60).collect();
    let x = [0u8, 1, 2, 3];
    assert_eq!(
        hex::encode(keccak::kmac128_native(&key, &x, 32, b"")),
        "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e"
    );
    assert_eq!(
        hex::encode(keccak::kmac128_native(&key, &x, 32, b"My Tagged Application")),
        "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5"
    );
}

#[test]
fn kmac128_circuit_matches_reference() {
    for (klen, xlen, out_len, squeeze) in [
        (32usize, 4usize, 32usize, 32usize),
        (32, 76, 4128, 3328),
        (32, 145, 8514, 6930),
        (32, 0, 200, 170),
    ] {
        let key = rnd(klen, 1);
        let x = rnd(xlen, 2);
        let want = keccak::kmac128_native(&key, &x, out_len, b"Liquid/rangeproof/genrand/v1");
        let mut c = Ckt::new();
        let k = c.secret_bits(&key);
        let xb = c.public_bits(&x);
        let got = keccak::kmac128(&mut c, &k, &xb, out_len, b"Liquid/rangeproof/genrand/v1", squeeze);
        assert_eq!(bytes_val(&got), want[..squeeze].to_vec(), "{klen} {xlen} {out_len}");
        // Public prefix block free, then one permutation for the key block and one per
        // 168 output bytes.
        let perms = 1 + squeeze.div_ceil(168);
        assert_eq!(c.cost.and, 38_400 * perms as u64, "{klen} {xlen} {out_len}");
    }
}
