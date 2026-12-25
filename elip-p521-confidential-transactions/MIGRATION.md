# Moving Liquid Confidential Transactions to P-521

A high-level description of the migration specified in two ELIP drafts,
[Migration of Confidential Transactions to P-521](../elip-p521-confidential-transactions.mediawiki) (the migration ELIP) and
The Switch: Disabling secp256k1 in Confidential Transactions (the Switch ELIP),
with the numbers measured by this crate (`cargo run --release --bin report`, see
[REPORT.md](REPORT.md)).

## Why

The supply of every asset on Liquid is sound only while discrete logarithms on `secp256k1` are hard:
whoever can compute them can open a confidential output to any amount and asset, and the resulting
inflation is invisible because amounts are never revealed. On 2 December 2026 the NSA told operators
of national security systems to accelerate their move to post-quantum cryptography immediately and to
flag elliptic curves other than P-384 and P-521, US agencies and eight large technology companies
called for the same migration after AI companies disclosed new cryptanalytic results, and press
reports describe a classical attack on elliptic-curve cryptography that some Bitcoin developers
consider likely to affect `secp256k1`. No attack has been published, but that is reason enough to
plan for a break before one is.

Two facts shape the plan:

- **Old outputs can be saved.** Every Liquid range proof is generated deterministically from a seed
  `eta`, and `(proof, eta)` binds the amount and asset even against an adversary who later solves
  discrete logarithms (coincidental switch commitments, ePrint 2026/2173). So the network can *switch*:
  stop trusting `secp256k1` commitments and require the switch opening instead.
- **New outputs need another group** to stay confidential. P-521 keeps Pedersen commitments,
  Back-Maxwell range proofs and surjection proofs as they are, just on a larger curve.

## The plan

| Height | ELIP | What happens |
|---|---|---|
| `H1` | the migration ELIP, the Switch ELIP and the HKE ELIP (`elip-hke-confidential-transactions.mediawiki`), one hard fork | P-521 commitments (prefixes `0x0c`-`0x0f`), range-proof versions (version 2 on P-521, with a version byte and a KMAC128 key expansion), P-521 surjection proofs, *migration records* that bring `secp256k1` inputs into P-521 transactions and `secp256k1` outputs out of them (reverse bridge), HKE nonces (HKE v2, ECDH on P-521 and ML-KEM-768) required on confidential P-521 outputs, switch openings and range-proof digests |
| `H1 .. H2` | — | wallets move funds; `secp256k1` transactions still valid; P-521 funds can still pay `secp256k1` outputs |
| `H2` | the Switch ELIP, soft fork, the switch | no new confidential `secp256k1` outputs; old ones are spent only with a switch opening; can be brought forward by another soft fork |
| later | a later proposal | a switch of P-521, possibly with private switch proofs (record `0x04`) for version-2 outputs |

Range proofs get a version. Version 1 is today's proof on `secp256k1`, with no version byte and the
RFC 6979 key expansion of `secp256k1-zkp`. Version 2 is the same proof on P-521, preceded by the byte
`0x02`, which is hashed with the header, and its prover derives its randomness with KMAC128. Every
P-521 asset blinder is `hash_to_field(sigma)` of a 32-byte seed `sigma`, which the range-proof
message carries in its place, so that recipients of reissuance tokens can reissue with the 32-byte
`assetBlindingNonce`; P asset commitments are therefore computationally hiding (about 2^128 against
a quantum adversary), while value commitments stay perfectly hiding.

A transaction balances in exactly one group. A `secp256k1` input in a P-521 transaction carries a
migration record that says what it contributes to the P-521 balance, and so does a `secp256k1`
output of a P-521 transaction:

| Record | ELIP | Reveals | Sound after the input's group breaks | Size | Accepted |
|---|---|---|---|---|---|
| `0x01` opening | 1 | amount, asset | no | 105 B | `H1 .. H2` |
| `0x02` cross-group bridge | 1 | asset within N candidates | no | 703 B for N = 3 | `H1 .. H2` |
| `0x03` switch opening | 2 | amount, asset | yes, for outputs created before the break | 4311 B (incl. the old range proof) | `secp256k1` inputs from `H1` |
| `0x04` private switch proof | 2, informative | asset | yes | see below | not activated |
| `0x05` reverse bridge (output) | 1 | asset within N candidates | no | 703 B for N = 3 | `H1 .. H2` |

Nodes keep `SHA256(rangeproof)` for every unspent coin with a confidential value, `secp256k1` or
P-521, from `H1`, so that a switch opening can be checked against the proof the spender supplies.
Outputs with an explicit value and a blinded asset carry no range proof, and single-ring proofs with
a blinded asset cannot carry the asset message: such outputs cannot be switched and must move before
`H2`. A record carries only the fields that open a confidential field of the spent output.

## What it costs

| | secp256k1 | P-521 |
|---|---|---|
| Range proof, 52 bits | 4174 B (version 1) | 8561 B (version 2) |
| Output with an HKE nonce (1155 B, HKE v2) | 9285 WU | 14046 WU |
| Confidential outputs per block (HKE) | 430 | 284 |
| Variable-base scalar multiplication, relative time (RustCrypto) | 1 | about 14 |

A P-521 range proof is about twice as large and, with comparable implementations, an order of
magnitude slower to verify. Bulletproofs would be six times smaller, but they carry no coincidental
switch commitment; Back-Maxwell proofs keep the next migration (away from P-521) possible without
revealing amounts. A P-521 output carries only an HKE nonce, whose key exchange is on P-521 as well,
so it depends on `secp256k1` for neither its supply nor its confidentiality.

## Private migration: three options

**1. Cross-group Sigma protocol before the switch (record `0x02`, migration ELIP).**
The protocol of `dl/zkp` (`Pi_cross`, after Chase–Orrù–Perrin–Zaverucha, ePrint 2022/1593) proves
that a `secp256k1` commitment and a P-521 commitment hide the same small integer, using a Sigma
protocol with aborts and a range proof. For CT the shared integer is the amount `v < 2^64`, and the
range proof already exists: the range proof of the spent output. Prototype in
[`src/crossgroup.rs`](src/crossgroup.rs):

- value proof 145 B (`c` 16, `sigma_v` 31, `sigma_1` 32, `sigma_2` 66), prove and verify in 1 to 3 ms;
  `B_x + B_c + B_f = 64 + 128 + 56 = 248` bits stays below both group orders, so `sigma_v` never wraps;
- asset: an AOS ring over N candidate assets with one `secp256k1` and one P-521 response per member,
  `32 + 98 N` bytes;
- the whole record, with the two shadow commitments and the candidate ids, is 703 B for N = 3,
  roughly 5700 bridged inputs per block.

*Feasibility:* high. The statement is the simplest case of the protocol (one shared integer, two
Pedersen commitments), proofs are tiny and fast, and amounts stay hidden.

*Risks:*

- **Soundness rests on `secp256k1`.** Anyone who solves discrete logarithms on `secp256k1` can open
  the old commitment to any `v` and prove the equality for it. This is no worse than the S domain
  itself before the switch (the same attacker can inflate there and migrate later), but after the
  switch it would be an open mint, so the bridge must close at `H2`.
- **A secret break before `H2` is undetectable**, with or without this bridge. The plan depends on
  `H2` coming first, so the window `H1 .. H2` should be short and the switch ready to be pulled forward.
- **The existing code is not deployable as is.** The `zkp` crate is a research fork (its README says
  not production-ready), built on arkworks (not constant-time), its scalars are bounded by
  `BigInt<4>`, so P-521 does not fit, and its range proofs are Bulletproofs on ristretto255. For
  Liquid the protocol should be implemented in `secp256k1-zkp` next to the P-521 module, reusing the
  output's existing range proof, with test vectors and an audit.
- **The soundness proof should be pinned down** for exactly this statement (the slides sketch it for
  a slightly weaker class); the main theorem of ePrint 2022/1593 covers it, but the parameters, the
  reuse of a range proof created in an earlier transaction, and the transcript (outpoint, both
  commitments, both generators) belong in the specification.
- **Asset privacy is relative to the candidate set**, which is public.
- No privacy risk against quantum adversaries: shadow commitments are perfectly hiding and the proof
  is statistically zero-knowledge.

**2. Switch opening (record `0x03`, Switch ELIP).** Always sound and cheap to verify (about one
range-proof verification, plus one replay of the key expansion, 1242 SHA-256 compressions for a
version-1 proof), but it reveals the amount and asset of the input. It is valid from `H1` and the
only path for `secp256k1` outputs after `H2`. The version of the spent range proof names the key expansion to
replay.

**3. Private switch proof (record `0x04`, informative in the Switch ELIP).** A zero-knowledge proof of the
relation below. For version-1 outputs it is far larger than a block, so the Switch ELIP does not activate
it for `secp256k1`; it describes it for version-2 outputs, for a later switch of P-521.

## The relation of a private switch

The switch opening is proven as *full verification by re-encryption*, `Verify_full,ReEnc`. A
Back-Maxwell range proof encrypts its message under key material derived from the seed `eta`: at
every position that is not the true one the response is `pad XOR message`, and at the true one the
Borromean nonce `s + e x` is. The predicate re-encrypts the message for the claimed digits and
compares, so the circuit has no elliptic-curve arithmetic and one modular multiplication.

```
Public, for every input and output o:
  the range proof pi_o (its SHA256 equal to the digest of the coin for an input), C_o, C_{A,o},
  the scriptPubKey, hence header_o (min_o, exponent e_o), ring sizes w_{o,i},
  responses s_{o,i,j}, challenges e_{o,0,j} of ring 0,
  and the tail X_o = ser(C_o) || ser(C_{A,o}) || header_o;
  the revealed asset A_o and the message item b_o of ring 0, position 1
  (the asset blinder r_{a,o} on version 1, its seed sigma_o on version 2);
  every outpoint, explicit input and issuance of the transaction, and the fee f_A of every asset.
Witness: eta_o and the digits d_{o,i} of every input and output.

Outside the proof (the verifier, on public data):
  N1  RPVerify(C_o, C_{A,o}, pi_o, scriptPubKey_o) = 1, which rejects points at infinity
  N2  C_{A,o} = HashToGroup(A_o) + r_{a,o} G, with r_{a,o} = hash_to_field(sigma_o) on version 2
In the proof:
  P1  d_{o,i} < w_{o,i};  u_o = sum_i d_{o,i} 4^i;  v_o = min_o + 10^{e_o} u_o
  P2  (pad_{o,i,j}, x_{o,0}) := KDF(eta_o, X_o)                       pads first, then x_0
  P3  for every i and j != d_{o,i}:  s_{o,i,j} = pad_{o,i,j} XOR mu_{i,j}(u_o, A_o, b_o)
  P4  s_{o,0,d_0} + e_{o,0,d_0} x_{o,0} = pad_{o,0,d_0} XOR mu_{0,d_0}   (mod q)
  P5  for every asset A:  sum_{inputs with A_o = A} v_o + explicit inputs of A
                        = sum_{outputs with A_o = A} v_o + f_A   (over the integers)
```

The message `mu` holds `A` and `b_o` in positions 0 and 1 of ring 0, the amount encoding of `u_o`
in one position of the last ring, and zero elsewhere. Grouping by asset is public, since the assets
are. This is the relation the crate measures, with outputs bound by the same predicate; the Switch ELIP
leaves the commitment of the outputs of a later switch open, and with it the relation is complete
only once that is chosen. Version 2 requires exponent 0 and at least two rings by consensus; the
crate implements exponent 0 for both versions. For outputs in a still-trusted group (a private
switch of `secp256k1` inputs into P outputs), proving each output with the same predicate is the
Pedersen opening that P6 needs, without elliptic-curve arithmetic in the circuit; for a switch of
P-521 itself the outputs must be commitments of the successor domain.

**What stays hidden.** Amounts and seeds; the value blinders are not needed at all. The asset and
its blinder are revealed: N2 is what ties the id written in the range-proof message to the asset
committed in `C_A` (and established by the surjection proof when the output was created), and moving
it into the circuit would need hashing to the curve and a scalar multiplication there, two orders of
magnitude more than everything else. So the private switch hides amounts, not assets.

**Two checks that look redundant**, both reproduced by the tests in [`tests/reenc.rs`](tests/reenc.rs)
with the check turned off and on:

- **N1 rejects points at infinity.** A creator who sets a ring blinder to zero makes that ring's
  true response free and can later open the ring to any digit.
- **P4 checks the nonce of ring 0.** Without it, the message in the true position of ring 0 is
  never checked. If the true digit is 1, the asset blinder is there: a creator who commits `C_A` to
  a worthless asset but writes the id of L-BTC into position 0 can, after a break, open the output
  as L-BTC with `r' = log(C_A - H(L-BTC))`. This fools the circuit on both curves, and restricting
  openings to issued assets does not stop it; on version 2, N2 stops it as well, because the opener
  must reveal a seed with `hash_to_field(sigma') = r'`, a preimage. If the true digit is 0, the asset id is there, and a creator who
  encodes `v + 1` in the amount slot can claim digit 1 and a random asset id (only on `secp256k1`,
  where the id fills its 32-byte slot). P4 is what witness recovery already does for ring 0.

**Cost** (52-bit amounts, VOLE-in-the-head with 11 repetitions):

| Key expansion | `secp256k1` | proof | P-521 | proof |
|---|---|---|---|---|
| RFC 6979, `generate` per value (version 1) | 27.1 M AND | 35.5 MiB | 40.6 M AND | 53.2 MiB |
| RFC 6979, one `generate` call | 7.13 M AND | 9.36 MiB | 14.4 M AND | 18.9 MiB |
| KMAC128, today's order | 1.33 M AND | 1.75 MiB | 2.68 M AND | 3.52 MiB |
| KMAC128, pads first (version 2) | 0.95 M AND | 1.24 MiB | 1.95 M AND | 2.56 MiB |

Version 1 exists only on `secp256k1` and version 2 only on P-521; the other cells are for
comparison. Every row includes P1, P3 and P5 for one output (116 AND gates) and P4 (about 1.4·10^5
AND on `secp256k1` and 3·10^5 on P-521: selecting the pad, `e x_0`, and the reduction with a
quotient from the prover). For version-1 outputs the sequential HMAC-DRBG makes the proof far larger
than a block. Version 2 therefore replaces the key expansion by one KMAC128 call (the SP 800-108r1
KDF) whose output holds all pads first, then the ring blinders, with nothing discarded and nothing
redrawn. The proof format, its
verification and `secp256k1_rangeproof_rewind` are unchanged, and so is the security proof of
coincidental switch commitments, which models the key expansion as a random oracle. The paper
branch `circuit-friendly-liquid` (section *A Circuit-Friendly Key Expansion for Liquid*) states the
predicate, the relation and a binding sketch.

Even with KMAC128, one P-521 opening is 2.56 MiB of VOLE-in-the-head proof (one per block),
and a 1-in-1-out migration whose output is also proven needs 5.09 MiB, more than a block, because
VOLE-in-the-head grows linearly with the statement. Version 2 makes the statement 21 times smaller
than version 1 would on P-521, whichever proof system is chosen.

**STARK benchmark.** A zero-knowledge STARK grows only slowly with the statement. Measured with
Plonky3 (commit `0d803737`: KoalaBear with a degree-4 extension, hiding FRI, Keccak-256 Merkle trees
and Fiat-Shamir, `KeccakAir` with 2633 columns and 24 rows per permutation) on the 43 Keccak-f of
real version-2 openings, two cores, median of 3 runs:

| FRI | Soundness, conjectured / proven | 1 opening | 1-in-1-out | Batch | Prove per opening |
|---|---|---|---|---|---|
| blowup 2, 87 queries | 100 / 59 bits | 1131 KiB | 1147 KiB | 1209 KiB for 31 | 0.2-0.37 s |
| blowup 8, 29 queries | 101 / 59 bits | 453 KiB | 458 KiB | 476 KiB for 15 | 0.28-0.5 s |
| blowup 8, 64 queries | 107 / 97 bits | 884 KiB | 897 KiB | 912 KiB for 7 | 0.3-0.65 s |

Verification takes 11 to 16 ms. The rest of the relation (absorbing `X`, P1, P3, P4, P5) was
measured only through stand-in columns of the same width, which add about 23% in a single table;
lookups should cost less. Caveats: the smallest proofs rest on conjectured FRI soundness; the
quantum random-oracle bounds of the Fiat-Shamir transform, Grover on the grinding bits and the
collision resistance of the Merkle hash lower the quantum security; the zero-knowledge prover needs
about 125 KiB of memory per trace row; and STWO has no Keccak-f AIR, so it was not measured on this
relation. Version-1 openings (1242 SHA-256 compressions, 14 times the AND gates of version 2 on P-521) were
measured with Plonky3's SHA-256 AIR (one row per compression, 7728 columns), the DRBG chaining and
P1/P3 constrained and P4/P5 as stand-ins: one opening is 1273 KiB (compact) or 2480 KiB (96 proven
bits), 1.5-2 s to prove and about 1.1 GiB; one version-1 input into one P-521 output is 1762 KiB,
two per block; six openings share 1292 KiB. Against VOLE-in-the-head that is 28 times smaller, but
the width of the AIR (about 32 KiB per FRI query) limits it to about two migrations per block
unless proofs are batched across transactions, narrowed with lookups, or made recursive.

## Recommendation

Use the cross-group bridge as the default private path between `H1` and `H2`, the switch opening as
the only path after `H2`, and version-2 range proofs for every P-521 output from `H1`. Keep
`H1 .. H2` short.

## Open questions

- Values of `H1` and `H2`. Since switch openings are valid from `H1`, `H2` is a soft fork and can
  be brought forward by another soft fork in an emergency.
- Outputs that cannot move before `H2` (timelocks past `H2`, presigned transactions that create
  `secp256k1` fields, covenants requiring a `secp256k1` successor, absent co-signers). Recipients
  without P-521 support can be paid from P-521 funds through the reverse bridge until `H2`, but
  their software must parse the new serialization.
- Formal proofs: binding of `Verify_full,ReEnc` (AGM or forking across outputs), and the
  cross-group bridge with a reused range proof.
- A P-521 module for `secp256k1-zkp`, and its verification cost at full blocks.
- Simplicity jets for P-521 commitments, and the PSET extension.
- A proof system for record `0x04`: soundness level (conjectured or proven FRI bounds, quantum
  random-oracle model), one proof per transaction or aggregated per block, and whether version-1
  outputs can be switched privately with a STARK.
- On P-521 the circuit squeezes 66-byte pads. A later range-proof version that puts the last 32
  bytes of every pad first and checks only those would bring P-521 close to the `secp256k1` cost,
  provided P4 still sees the full pads of ring 0.
