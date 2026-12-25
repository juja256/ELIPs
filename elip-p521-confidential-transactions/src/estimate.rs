//! Proof-size models.
//!
//! VOLE-in-the-head: a proof commits to every witness bit once per repetition, so its size is
//! about `tau * W / 8` bytes plus the openings of the GGM trees and the final checks.  The
//! constant is calibrated on FAEST (v2 parameter sets): FAEST-128s has `tau = 11`, a
//! 1600-bit witness and 5006-byte signatures, FAEST-128f has `tau = 16` and 6336 bytes.  A
//! prototype for one SHA-256 compression measured 45.9 KB at `tau = 16`, which the model
//! reproduces (45.1 KB + 3.1 KB).

/// Bytes of a VOLE-in-the-head proof of a circuit with `witness_bits` committed bits.
pub fn voleith_bytes(witness_bits: u64, tau: u64) -> u64 {
    let overhead = match tau {
        11 => 2806,
        16 => 3136,
        _ => 200 * tau + 600,
    };
    (tau * witness_bits).div_ceil(8) + overhead
}

pub fn kib(b: u64) -> String {
    if b >= 10 * 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 * 1024 {
        format!("{:.2} MiB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} KiB", b as f64 / 1024.0)
    }
}

/// Serialized size of a Back-Maxwell proof: header, sign bits, x coordinates of the
/// sub-commitments, `e_0`, and the responses.
pub fn bmrp_bytes(rings: usize, base: usize, coord: usize, scalar: usize, header: usize) -> usize {
    header + ((rings + 6) >> 3) + (rings - 1) * coord + 32 + rings * base * scalar
}

/// Surjection proof of secp256k1-zkp: 2-byte count, input bitmap, `e_0`, one response per
/// used input.
pub fn surjection_bytes(n_inputs: usize, used: usize, scalar: usize) -> usize {
    2 + n_inputs.div_ceil(8) + 32 + used * scalar
}
