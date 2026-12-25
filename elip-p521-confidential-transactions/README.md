# Reference code for the P-521 migration of Confidential Transactions

Reference code in Rust for two ELIP drafts:
[Migration of Confidential Transactions to P-521](../elip-p521-confidential-transactions.mediawiki) (version-2 range proofs on
P-521, the cross-group proofs of migration record `0x02`) and
The Switch: Disabling secp256k1 in Confidential Transactions (switch
openings of both range-proof versions, and Boolean circuits with cost measurements for the private
switch proof). [MIGRATION.md](MIGRATION.md) describes the
migration at a high level, and [REPORT.md](REPORT.md) holds the measurements.

The crate `ct_p521` contains:

| Module | What |
|---|---|
| `circuit`, `gadgets` | a tracing Boolean circuit builder (public wires are free, AND of two secret wires is counted) and gadgets: SHA-256 with midstates, the RFC 6979 HMAC-DRBG of `secp256k1-zkp`, Keccak-f[1600] and KMAC128, integers |
| `curve` | `secp256k1` and P-521 behind one trait: range-proof point serialization, scalar encodings, asset generators, asset blinders from seeds on P-521 |
| `genrand` | the key expansion of Back-Maxwell range proofs: today's RFC 6979 (a bit-for-bit replica of `secp256k1_rangeproof_genrand`) and KMAC128 with pads first, natively and as a circuit |
| `bmrp` | Back-Maxwell range proofs in the `secp256k1-zkp` format: version 1 on `secp256k1`, version 2 (version byte `0x02`) on P-521, with either key expansion: prove, verify (with the infinity check), rewind |
| `reenc` | full verification by re-encryption (`Verify_full,ReEnc`): the switch opening with no group arithmetic in the circuit, including the nonce check of ring 0, and its native checks |
| `crossgroup` | the pre-switch bridge: cross-group Sigma protocol with aborts for the amount, and an AOS ring for the asset, `secp256k1` and P-521 |
| `migration` | real Liquid outputs (via `secp256k1-zkp`), P-521 outputs, and composed migration relations with integer balance |
| `estimate` | proof-size models (VOLE-in-the-head, Back-Maxwell, surjection) |

## Running

```sh
cd elip-p521-confidential-transactions
cargo test --release                          # also runs the predicate on real Liquid proofs
cargo run --release --bin report > REPORT.md  # reproducible apart from timings
cargo bench                                   # witness generation of the predicate, P-521 range proofs
```

Tested with Rust 1.97.

The tests check, among others, that:

- the RFC 6979 signer reproduces `secp256k1_rangeproof_sign` byte for byte (154 DRBG calls, 1242
  SHA-256 compressions for a 52-bit proof), and `secp256k1-zkp` verifies proofs made with KMAC128;
- the KMAC128 circuit matches `tiny-keccak` and the samples of NIST SP 800-185;
- version-2 proofs prove, verify and rewind (8561 bytes for 52 bits), start with the version byte,
  are rejected with another one or with a single ring, and carry the seed `sigma` of the asset blinder
  `r_a = hash_to_field(sigma)` in ring 0;
- the cross-group proofs of record `0x02` use the tagged transcripts of the ELIP and are bound to
  the spent outpoint;
- `Verify_full,ReEnc` accepts the true opening and rejects other amounts, seeds and assets, for
  version-1 outputs, version-2 outputs and, for comparison, KMAC128 outputs on `secp256k1`;
- each attack in [MIGRATION.md](MIGRATION.md) (zero blinder, asset blinder in the true position,
  and, on `secp256k1` only, asset id in the true position) fools the predicate without the check
  that stops it, and fails with it;
- migration relations reject inflation by one unit.

## Caveats

- Research prototype: nothing here is constant-time, and the P-521 code is not optimised.
- Proof sizes for VOLE-in-the-head are a model calibrated on FAEST and on a one-compression
  prototype, not the output of a prover.
- Only exponent 0 of the range proof is implemented.
