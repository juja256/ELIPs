# ELIP HKE reference implementation

Python reference implementation of the Specification section of `../elip-0222.mediawiki`, for both parameter sets: HKE v1 on secp256k1 and HKE v2 on P-521, both with ML-KEM-768.
It is for checking the spec, not for production: neither secp256k1lab, nor `p521.py`, nor `kyber-py` is constant time.
Requires Python 3.11 or later (secp256k1lab's minimum).

## Run

```sh
cd elip-0222
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -v
```

## Files

- `hke.py` — the spec, function by function, as methods of the parameter sets `V1` and `V2`.
- `p521.py` — the curve P-521 for HKE v2: point arithmetic and the compressed SEC1 encoding.
- `secp256k1lab/` — vendored copy of secp256k1lab (see below); not modified.
- `pyproject.toml` — packages `hke` so that other code can depend on it with `pip install -e`.
- `test_hke.py` — correctness and invalid-ciphertext tests for both parameter sets, and the RFC 9380 and RFC 9497 vectors for `expand_message_xmd` and `hash_to_field`.
- `gen_vectors.py` — writes `vectors_v1.json` and `vectors_v2.json` from fixed, label-derived inputs.
- `vectors_v1.json`, `vectors_v2.json` — the test vectors of HKE v1 and HKE v2.
- `test_vectors.py` — checks the implementation against both vectors files, and that they match what `gen_vectors.py` produces.
- `fetch_acvp.py` — downloads NIST's ACVP test vectors for ML-KEM-768 and P-521 into `acvp/`, pinned to an ACVP-Server commit.
- `test_mlkem_acvp.py` — checks the ML-KEM-768 backend against `acvp/`.
- `test_p521_acvp.py` — checks the P-521 backend against `acvp/`.

## Primitives

The reference implements the HKE layer itself, P-521 and `expand_message_xmd`; the other primitives come from canonical, pinned sources, and each is checked against NIST's or the IETF's vectors.

- **secp256k1:** a vendored copy of [secp256k1lab](https://github.com/secp256k1lab/secp256k1lab) at version 1.0.0 (commit [`44dc4bd893b8f03e621585e3bf255253e0e0fbfb`](https://github.com/secp256k1lab/secp256k1lab/commit/44dc4bd893b8f03e621585e3bf255253e0e0fbfb)), imported the same way as in the BIP-352 and BIP-374 reference implementations.
  The vendored source files are byte-identical to the copy in `bitcoin/bips/bip-0352/secp256k1lab` (same git blob hashes).
  `k*P` is `GE.__rmul__`, `cbytes` is `GE.to_bytes_compressed`, `lift` is `GE.from_bytes_compressed` behind explicit length, prefix and `X < p` checks (the library asserts rather than raises on length), and `H_t` is `util.tagged_hash`.
- **P-521:** `p521.py`, about 150 lines: affine points with an explicit point at infinity, double-and-add in Jacobian coordinates, and the compressed encoding, with decompression by the square root `y = rhs^((p+1)/4)` since `p = 3 mod 4`.
  The curve constants are those of NIST SP 800-186, §3.2.1.5.
  It passes every P-521 case of NIST's ACVP vectors that applies: 70 KAS-ECC cases (the shared secret `Z = x(d*Q)` and the public key `d*G`; 4 with an invalid server key, which the point constructor rejects), 6 ECDSA `keyGen` cases (`d*G`) and 3 ECDSA `keyVer` cases (a point off the curve and a coordinate out of range are rejected).
  `lift` adds the length, prefix and `X < p` checks before decompression.
- **`expand_message_xmd` and `hash_to_field`:** implemented from RFC 9380, §5.2 and §5.3.1, with SHA-512 from `hashlib`; they pass the SHA-512 vectors of RFC 9380 (Appendix K.3) and the P521-SHA512 `DeriveKeyPair` vectors of RFC 9497 (Appendix A.5), which reduce to `hash_to_field` with `L = 98`.
- **ML-KEM-768:** [`kyber-py`](https://github.com/GiacomoPope/kyber-py) 1.2.0 (pinned in `requirements.txt`), a direct transcription of FIPS 203.
  No BIP ships ML-KEM, so there is no BIP convention to follow here.
  It passes every ML-KEM-768 case in NIST's ACVP vectors for the functions HKE uses: 25 `keyGen` (`KeyGen_internal(d, z)`), 25 `encapsulation` (`Encaps_internal(ek, m)`), 10 `decapsulation` (5 with a modified ciphertext, i.e. implicit rejection) and 10 `encapsulationKeyCheck` (`CheckEK`).
  The ACVP vectors are the conformance test for FIPS 203, so any implementation that passes them computes the same function on these inputs.

## Correspondence with the pseudocode

| Spec | `hke.py` |
|---|---|
| A parameter set: HKE v1, HKE v2 | `V1`, `V2`, objects of `HKEv1` and `HKEv2`; `V2.Encaps` is `Encaps` of HKE v2 |
| `G`, `n`, `p`, `L_x`, `L_pt` | `V1.G`, `V1.n`, ... (and `SECP256K1`, `P521` for the curves) |
| `cbytes`, `int`, `lift` | `ps.cbytes`, `int_`, `ps.lift` (returns `None` on failure) |
| `H_t`, `H_blind`, `H_kem-d`, `H_kem-z`, `H_ecdh`, `H_seed` | `H`, `V1.H_blind`, `ps.H_kem_d`, `ps.H_kem_z`, `ps.H_ecdh`, `ps.H_seed`, with the tags of the parameter set |
| `DeriveScalar` | `ps.DeriveScalar`: `int_(H_blind(msk)) % n` in `V1`, `hash_to_field(msk)` in `V2` |
| `hash_to_field`, `expand_message_xmd` | `V2.hash_to_field`, backed by `hash_to_field` and `expand_message_xmd` |
| `KEM.KeyGen_internal`, `KEM.Encaps`, `KEM.Encaps_internal`, `KEM.Decaps`, `L_ek`, `L_c` | `KEM.*`, backed by `kyber-py` |
| `KEM.CheckEK` | `KEM.CheckEK`, implemented directly from FIPS 203 §7.2 and checked against NIST ACVP |
| `expandDecapsulationKey`, `KeyGen`, `Encaps`, `EncapsDerand`, `Decaps` | same names, same step order, as methods of the parameter set |
| "fail" | `raise HKEFailure` |

## Tests

Every test of `test_hke.py` that does not name a parameter set runs for both.

- **Correctness:** round trip `Decaps(Encaps(B_bytes, ek)) = K`, deterministic `expandDecapsulationKey`, object sizes, randomized `Encaps`.
- **Invalid public key:** every class of invalid `B_bytes` (empty, `O`, bad prefix, uncompressed, hybrid, wrong length, `X >= p`, `X` not on the curve) makes `Encaps` raise `HKEFailure`.
- **Primitive wiring:** generator encodings, the order of P-521, `lift`/`cbytes` round trip, `lift` rejecting uncompressed and hybrid encodings, a non-canonical `X = p + k` (which reduces to a valid x coordinate) and points of the other curve, the tagged hash equal to the BIP340 formula for every tag, `K_c = H_ecdh(cbytes(e*B))` in both parameter sets, and `DeriveScalar` of v2 equal to `hash_to_field` with its tag.
- **Independence:** one `msk` gives unrelated keys under v1 and v2, and a ciphertext of one parameter set fails under the other.
- **Encapsulation key check:** `Encaps` rejects an `ek` of the wrong length or with a coefficient `>= q`; `CheckEK` agrees with `kyber-py` on boundary values at the first and last coefficient of each polynomial, and ignores the last 32 bytes (`rho`).
- **Ephemeral scalar:** `EncapsDerand` rejects `e` outside `[1, n-1]` (`0`, `n`, `n + 1`, and `2^256 - 1` or `2^528 - 1`) and accepts both bounds; it also rejects an `m` that is not 32 bytes.
- **Randomness:** with `secrets` replaced, `Encaps` equals `EncapsDerand` with `e = 1 + randbelow(n - 1)` and a 32-byte `m`, at the smallest and largest draw; `KeyGen` returns a 32-byte `msk`.
- **Unreachable branches:** with `H_blind` or `hash_to_field` replaced, `expandDecapsulationKey` reduces `H_blind(msk)` modulo `n` and fails on `b = 0`; no real `msk` reaches either, so no vector covers them.
- **Invalid ciphertext, implicit rejection:** a tampered `c`, a different valid `E`, `-E`, a ciphertext for another recipient, or `E` and `c` taken from different encapsulations all decapsulate without error to a wrong `K`; rejection is deterministic.
- **Invalid ciphertext, explicit failure:** wrong `|c|` and every class of invalid `E_bytes` (empty, `O`, bad prefix, uncompressed, hybrid, wrong length, `X >= p`, `X` not on the curve) raise `HKEFailure`.

## Test vectors

`vectors_v1.json` and `vectors_v2.json` have five groups each; byte strings and scalars are lowercase hex, scalars `L_x`-byte big-endian (32 bytes in v1, 66 in v2).
Each vector has a `comment`, its inputs under `given`, and the values an implementation must compute under `expected`.
The two `*_failure` groups have no `expected`: the call must fail.

| Group | `given` | `expected` |
|---|---|---|
| `valid` | `msk`, `e`, `m` | `b`, `B`, `ek`, `dk`, `E_bytes`, `c`, `K_c`, `K_q`, `K` |
| `encaps_valid` | `B`, `ek`, `e`, `m` | `E_bytes`, `c`, `K_c`, `K_q`, `K`, for an `ek` that `KeyGen` does not produce |
| `implicit_rejection` | `msk`, `E_bytes`, `c` | the `K_c`, `K_q` and `K` that `Decaps` computes |
| `decaps_failure` | `msk`, `E_bytes`, `c` | none; `Decaps` fails |
| `encaps_failure` | `B`, `ek`, `e`, `m` | none; `EncapsDerand` fails |

Regenerate with `.venv/bin/python gen_vectors.py`; output is deterministic.
`vectors_v1.json` is the former `vectors.json`, unchanged.
New `valid`, `encaps_valid` and `implicit_rejection` vectors are appended, so earlier ones keep their index.

Each vector targets a mistake that an implementation could make, and each failure vector has exactly one invalid input.
Beyond the generic cases, the vectors contain:

- `e = 1` and `e = n - 1`, the ends of the range that `Encaps` draws from, and an all-zero `m`;
- x coordinates of `B`, `E` and `e*B` that start with a zero byte (v1) or two zero bytes (v2), which catch an x encoded in fewer than `L_x` bytes, and a `K_c` and a `K_q` that start with a zero byte, which catch an implementation that does not handle them as fixed 32-byte strings;
- in v2, x coordinates of `B`, `E` and `e*B` whose first byte is `0x00` and `0x01`, and both parities of the y coordinate of `e*B`, which `K_c` hashes;
- an `ek` with coefficients `q - 1`, the largest valid value, and failing `ek`s with a coefficient `>= q` at both ends of each polynomial, or with the size of a valid ML-KEM-512 or ML-KEM-1024 key;
- for both `E_bytes` and `B_bytes`, encodings that other decoders accept: SEC1's `0x00` for `O`, uncompressed and hybrid encodings (all three accepted by OpenSSL, the last two by `secp256k1_ec_pubkey_parse`), the x-only encoding, all-zero bytes, a wrong prefix, `X >= p` that is valid mod `p`, `X` off the curve, and wrong lengths; in v2 also `X` with bit 527 set, which a decoder that masks `X` to 521 bits accepts, and a valid secp256k1 point;
- `e = 0`, `e = n` and values of `e` above `n`, and an `m` one byte short or too long;
- each way to get a wrong `K` without a failure: a modified `c`, which the KEM rejects implicitly, a different `E` with an unmodified `c`, and a ciphertext for another recipient.

No HKE vector reaches ML-KEM's rarely taken branches, such as SampleNTT reading more than 575 bytes of XOF output (probability 2^-38 per seed), since the KEM seeds are hashes of `msk`; an ML-KEM backend should also pass NIST's ACVP vectors, as `kyber-py` does in `test_mlkem_acvp.py`, and the C2SP CCTV and Wycheproof ML-KEM vectors.

During development, the secp256k1 side of the vectors was cross-checked once against a hand-written pure-Python implementation and libsecp256k1, in addition to secp256k1lab, and the P-521 side (`B`, `E_bytes` and the point `e*B` behind `K_c`) against OpenSSL through the Python `cryptography` package.
`K_q` and the implicit-rejection keys were additionally cross-checked once against PQClean's ML-KEM-768 (via `pqcrypto`).
