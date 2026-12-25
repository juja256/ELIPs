//! Gadgets, prototypes and benchmarks for migrating Liquid Confidential Transactions
//! from secp256k1 to P-521.
//!
//! * [`circuit`] and [`gadgets`]: a tracing Boolean circuit builder and gadgets (SHA-256,
//!   HMAC-DRBG, Keccak-f\[1600\] and KMAC128, integers).
//! * [`curve`]: `secp256k1` and P-521 behind one trait.
//! * [`genrand`]: the key expansion of range proofs, today's RFC 6979 HMAC-DRBG or KMAC128.
//! * [`bmrp`]: Back-Maxwell range proofs in the `secp256k1-zkp` format on either curve.
//! * [`reenc`]: full verification by re-encryption (`Verify_full,ReEnc`), the switch opening without
//!   group arithmetic in the circuit.
//! * [`crossgroup`]: the pre-switch bridge, a cross-group Sigma protocol with aborts.
//! * [`migration`]: outputs and composed migration relations.
//! * [`estimate`]: proof size models.
#![allow(clippy::needless_range_loop)]

pub mod bmrp;
pub mod circuit;
pub mod crossgroup;
pub mod curve;
pub mod estimate;
pub mod gadgets;
pub mod genrand;
pub mod migration;
pub mod native;
pub mod reenc;
