"""Unit tests for `hke.py` on fresh random keys, for both parameter sets.

`test_vectors.py` pins exact outputs; these tests check properties instead:
that a round trip recovers `K`, that every invalid input is rejected, and that
a modified ciphertext gives a wrong `K` rather than an error.
"""

import hashlib

import pytest

from kyber_py.ml_kem import ML_KEM_768 as kyber

import hke
from gen_vectors import flip, invalid_encodings, set_coefficient
from hke import H, KEM, L_c, L_ek, P521, PARAMETER_SETS, SECP256K1, V1, V2, HKEFailure

PS = pytest.mark.parametrize("ps", PARAMETER_SETS, ids=lambda ps: ps.version)


@pytest.fixture(scope="module", params=PARAMETER_SETS, ids=lambda ps: ps.version)
def ps(request):
    return request.param


@pytest.fixture(scope="module")
def recipient(ps):
    """A random recipient: `(msk, B_bytes, ek)`."""
    msk, (B, ek) = ps.KeyGen()
    return msk, B, ek


@pytest.fixture(scope="module")
def encapsulation(ps, recipient):
    """One encapsulation to `recipient`: `(K, (E_bytes, c))`."""
    _, B, ek = recipient
    return ps.Encaps(B, ek)


def resized(data: bytes, length: int) -> bytes:
    """`data` cut or zero-padded to `length` bytes."""
    return data[:length].ljust(length, b"\x00")


def invalid_points(ps):
    """Every kind of byte string that `lift` must reject, used for both B_bytes and E_bytes."""
    return [pytest.param(ps, bad, id=f"{ps.version}: {what}") for what, bad in invalid_encodings(ps, ps.cbytes(ps.G))]


INVALID_POINTS = pytest.mark.parametrize("ps,bad", invalid_points(V1) + invalid_points(V2))


# --- Curves -----------------------------------------------------------------


def test_secp256k1_generator_encoding():
    assert V1.cbytes(V1.G).hex() == (
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )
    assert V1.cbytes(2 * V1.G).hex() == (
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    )


def test_p521_generator_encoding():
    """The generator of FIPS 186-5: its y coordinate is even, so the prefix is 0x02."""
    assert V2.cbytes(V2.G).hex() == (
        "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3d"
        "baa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
    )
    assert len(V2.cbytes(V2.G)) == 67 and len(V2.xbytes(V2.G)) == 66


def test_p521_group_order():
    G, n = V2.G, V2.n
    assert (n - 1) * G == -G
    assert ((n - 1) * G + G).infinity
    assert 2 * G == G + G


@PS
def test_lift_inverts_cbytes(ps):
    for k in (1, 2, 3, 0xDEADBEEF, ps.n - 1):
        P = k * ps.G
        assert ps.lift(ps.cbytes(P)) == P


@PS
def test_lift_rejects_noncanonical_x(ps):
    """x = p + k would reduce to a valid x = k, so lift must reject it rather than reduce it."""
    k = 1 if ps is V1 else 0
    assert ps.lift(b"\x02" + k.to_bytes(ps.L_x, "big")) is not None
    assert ps.lift(b"\x02" + (ps.p + k).to_bytes(ps.L_x, "big")) is None


@PS
def test_lift_rejects_uncompressed_and_hybrid_encodings(ps):
    """lift accepts only the compressed form, whatever the uncompressed prefix."""
    uncompressed = ps.G.to_bytes_uncompressed()
    assert len(uncompressed) == 2 * ps.L_x + 1
    for prefix in (4, 6, 7):
        assert ps.lift(bytes([prefix]) + uncompressed[1:]) is None


def test_lift_rejects_points_of_the_other_curve():
    """Each parameter set reads only its own encoding length, so no point is read on the wrong curve."""
    assert V2.lift(V1.cbytes(V1.G)) is None
    assert V1.lift(V2.cbytes(V2.G)) is None


# --- Hashes -----------------------------------------------------------------


@pytest.mark.parametrize(
    "tag",
    [
        "ELIP-HKE/v1/blind",
        "ELIP-HKE/v1/kem-d",
        "ELIP-HKE/v1/kem-z",
        "ELIP-HKE/v1/ecdh",
        "ELIP-HKE/v1/seed/ML-KEM-768",
        "ELIP-HKE/v2/kem-d",
        "ELIP-HKE/v2/kem-z",
        "ELIP-HKE/v2/ecdh",
        "ELIP-HKE/v2/seed/ML-KEM-768",
    ],
)
def test_tagged_hash_matches_bip340_definition(tag):
    msg = bytes(range(100))
    t = hashlib.sha256(tag.encode()).digest()
    assert H(tag, msg) == hashlib.sha256(t + t + msg).digest()


def test_tags_of_each_parameter_set():
    msg = bytes(range(100))
    assert V1.H_seed(msg) == H("ELIP-HKE/v1/seed/ML-KEM-768", msg)
    assert V2.H_seed(msg) == H("ELIP-HKE/v2/seed/ML-KEM-768", msg)
    assert V2.H_kem_d(msg) == H("ELIP-HKE/v2/kem-d", msg)
    assert V2.H_kem_z(msg) == H("ELIP-HKE/v2/kem-z", msg)
    assert V2.H_ecdh(msg) == H("ELIP-HKE/v2/ecdh", msg)


EXPANDER_DST = b"QUUX-V01-CS02-with-expander-SHA512-256"


@pytest.mark.parametrize(
    "msg,length,uniform_bytes",
    [
        (b"", 32, "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba"),
        (b"abc", 32, "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc"),
        (b"abcdef0123456789", 32, "087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58"),
        (
            b"",
            128,
            "41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf"
            "254ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7e"
            "b00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961",
        ),
        (
            b"abc",
            128,
            "7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11bdd7732d8b38adb4a0edc26a0cef4bb4"
            "5217135456e58fbca1703cd6032cb1347ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b48843"
            "1851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1",
        ),
    ],
    ids=["empty, 32", "abc, 32", "abcdef0123456789, 32", "empty, 128", "abc, 128"],
)
def test_expand_message_xmd_rfc9380(msg, length, uniform_bytes):
    """`expand_message_xmd` with SHA-512 against RFC 9380, Appendix K.3."""
    assert hke.expand_message_xmd(msg, EXPANDER_DST, length).hex() == uniform_bytes


@pytest.mark.parametrize(
    "mode,sk",
    [
        (0, "0153441b8faedb0340439036d6aed06d1217b34c42f17f8db4c5cc610a4a955d698a688831b16d0dc7713a1aa3611ec60703bffc7dc9c84e3ed673b3dbe1d5fccea6"),
        (1, "015c7fc1b4a0b1390925bae915bd9f3d72009d44d9241b962428aad5d13f22803311e7102632a39addc61ea440810222715c9d2f61f03ea424ec9ab1fe5e31cf9238"),
        (2, "014893130030ce69cf714f536498a02ff6b396888f9bb507985c32928c4427d6d39de10ef509aca4240e8569e3a88debc0d392e3361bcd934cb9bdd59e339dff7b27"),
    ],
    ids=["OPRF", "VOPRF", "POPRF"],
)
def test_hash_to_field_rfc9497(mode, sk):
    """`hash_to_field` into the scalars of P-521 against the P521-SHA512 key derivation
    vectors of RFC 9497 (Appendix A.5), whose `DeriveKeyPair` is `HashToScalar` with
    `expand_message_xmd`, SHA-512 and `L = 98`, on its first try."""
    seed, info = bytes([0xA3]) * 32, b"test key"
    msg = seed + len(info).to_bytes(2, "big") + info + b"\x00"
    DST = b"DeriveKeyPairOPRFV1-" + bytes([mode]) + b"-P521-SHA512"
    assert hke.hash_to_field(msg, DST).to_bytes(66, "big").hex() == sk


def test_v2_scalar_is_hash_to_field_with_its_tag():
    msk = bytes(range(32))
    expanded = hke.expand_message_xmd(msk, b"ELIP-HKE/v2/blind", 98)
    assert V2.DeriveScalar(msk) == int.from_bytes(expanded, "big") % V2.n
    assert V2.expandDecapsulationKey(msk)[0] == V2.DeriveScalar(msk)


@PS
def test_shared_secret_hashes_the_compressed_point(ps):
    """K_c is H_ecdh(cbytes(e*B)) in every parameter set; only cbytes and the tag differ."""
    msk, (B_bytes, ek) = ps.KeyGen()
    e, m = 12345, bytes(32)
    K, (E_bytes, c) = ps.EncapsDerand(B_bytes, ek, e, m)
    K_c = H(f"ELIP-HKE/{ps.version}/ecdh", ps.cbytes(e * ps.lift(B_bytes)))
    K_q = KEM.Encaps_internal(ek, m)[0]
    assert K == H(f"ELIP-HKE/{ps.version}/seed/ML-KEM-768", K_q + K_c + c + E_bytes + ek + B_bytes)


# --- Correctness ------------------------------------------------------------


def test_keygen_is_deterministic_from_msk(ps, recipient):
    msk, B, ek = recipient
    (_, dk1, B1, ek1) = ps.expandDecapsulationKey(msk)
    (_, dk2, B2, ek2) = ps.expandDecapsulationKey(msk)
    assert (B1, ek1, dk1) == (B2, ek2, dk2)
    assert (ps.cbytes(B1), ek1) == (B, ek)


def test_parameter_sets_derive_independent_keys():
    """One msk gives unrelated keys under v1 and v2: their tags differ."""
    msk = bytes(32)
    (b1, dk1, _, ek1) = V1.expandDecapsulationKey(msk)
    (b2, dk2, _, ek2) = V2.expandDecapsulationKey(msk)
    assert b1 != b2 and ek1 != ek2 and dk1 != dk2


def test_sizes(ps, recipient, encapsulation):
    msk, B, ek = recipient
    K, (E_bytes, c) = encapsulation
    assert len(msk) == 32
    assert len(ek) == L_ek
    assert len(c) == L_c
    assert len(B) == len(E_bytes) == ps.L_pt == {"v1": 33, "v2": 67}[ps.version]
    assert ps.lift(E_bytes) is not None
    assert len(K) == 32
    # Every input to H_seed has one length per parameter set.
    assert 32 + 32 + L_c + 2 * ps.L_pt + L_ek == {"v1": 2402, "v2": 2470}[ps.version]


def test_v1_blinding_scalar_is_reduced_mod_n(monkeypatch):
    """b is H_blind(msk) reduced modulo n. No real msk reaches this: it needs H_blind(msk) >= n."""
    n = V1.n
    monkeypatch.setattr(V1, "H_blind", lambda msk: (n + 5).to_bytes(32, "big"))
    (b, _, B, _) = V1.expandDecapsulationKey(bytes(32))
    assert b == 5
    assert B == 5 * V1.G


@pytest.mark.parametrize("hash_value", [pytest.param(0, id="0"), pytest.param(V1.n, id="n")])
def test_v1_blinding_scalar_zero_fails(monkeypatch, hash_value):
    """KeyGen fails if b = 0. No real msk reaches this: it needs H_blind(msk) to be 0 or n."""
    monkeypatch.setattr(V1, "H_blind", lambda msk: hash_value.to_bytes(32, "big"))
    with pytest.raises(HKEFailure):
        V1.expandDecapsulationKey(bytes(32))


def test_v2_blinding_scalar_zero_fails(monkeypatch):
    """KeyGen fails if b = 0. No real msk reaches this: it needs hash_to_field(msk) = 0."""
    monkeypatch.setattr(V2, "hash_to_field", lambda msk: 0)
    with pytest.raises(HKEFailure):
        V2.expandDecapsulationKey(bytes(32))


@pytest.mark.parametrize("draw", ["smallest", "largest"])
def test_encaps_is_encaps_derand_with_fresh_randomness(ps, recipient, monkeypatch, draw):
    """Encaps draws e as 1 + randbelow(n - 1), which covers exactly [1, n-1], then 32 bytes of m."""
    _, B, ek = recipient
    draw = 0 if draw == "smallest" else ps.n - 2
    requests = []

    def randbelow(bound):
        requests.append(("randbelow", bound))
        return draw

    def token_bytes(length):
        requests.append(("token_bytes", length))
        return bytes(length)

    monkeypatch.setattr(hke.secrets, "randbelow", randbelow)
    monkeypatch.setattr(hke.secrets, "token_bytes", token_bytes)
    assert ps.Encaps(B, ek) == ps.EncapsDerand(B, ek, draw + 1, bytes(32))
    assert requests == [("randbelow", ps.n - 1), ("token_bytes", 32)]


def test_roundtrip(ps, recipient, encapsulation):
    msk, _, _ = recipient
    K, ct = encapsulation
    assert ps.Decaps(ct, msk) == K


@PS
@pytest.mark.parametrize("_", range(3))
def test_roundtrip_fresh_keys(ps, _):
    msk, (B, ek) = ps.KeyGen()
    K, ct = ps.Encaps(B, ek)
    assert ps.Decaps(ct, msk) == K


def test_encaps_is_randomized(ps, recipient):
    _, B, ek = recipient
    K1, (E1, c1) = ps.Encaps(B, ek)
    K2, (E2, c2) = ps.Encaps(B, ek)
    assert K1 != K2 and E1 != E2 and c1 != c2


@INVALID_POINTS
def test_encaps_rejects_invalid_B(ps, bad):
    _, ek = ps.KeyGen()[1]
    with pytest.raises(HKEFailure):
        ps.Encaps(bad, ek)


def e_out_of_range(ps):
    top = 8 * ps.L_x
    return [
        pytest.param(ps, 0, id=f"{ps.version}: 0"),
        pytest.param(ps, ps.n, id=f"{ps.version}: n"),
        pytest.param(ps, ps.n + 1, id=f"{ps.version}: n + 1"),
        pytest.param(ps, 2**top - 1, id=f"{ps.version}: 2^{top} - 1"),
    ]


@pytest.mark.parametrize("ps,e", e_out_of_range(V1) + e_out_of_range(V2))
def test_encaps_derand_rejects_e_out_of_range(ps, e):
    """EncapsDerand rejects e outside [1, n-1]; reducing instead would turn e = n + 1 into e = 1."""
    _, (B, ek) = ps.KeyGen()
    with pytest.raises(HKEFailure):
        ps.EncapsDerand(B, ek, e, bytes(32))


@pytest.mark.parametrize("length", [pytest.param(0, id="empty"), pytest.param(31, id="31"), pytest.param(33, id="33")])
def test_encaps_derand_rejects_wrong_length_m(ps, recipient, length):
    """EncapsDerand rejects an m that is not 32 bytes, rather than failing inside the KEM."""
    _, B, ek = recipient
    with pytest.raises(HKEFailure):
        ps.EncapsDerand(B, ek, 1, bytes(length))


@pytest.mark.parametrize("bound", ["1", "n - 1"])
def test_encaps_derand_accepts_e_at_bounds(ps, recipient, bound):
    msk, B, ek = recipient
    e = 1 if bound == "1" else ps.n - 1
    K, ct = ps.EncapsDerand(B, ek, e, bytes(32))
    assert ps.Decaps(ct, msk) == K


# --- Encapsulation key check (FIPS 203, 7.2) --------------------------------


def kyber_accepts(ek: bytes) -> bool:
    """Whether kyber-py's own encapsulation accepts `ek`, as an independent check of CheckEK."""
    try:
        kyber.encaps(ek)
        return True
    except ValueError:
        return False


@pytest.fixture(scope="module")
def ek_only():
    return V1.KeyGen()[1][1]


def test_check_ek_accepts_valid_key(ek_only):
    assert KEM.CheckEK(ek_only)


# Both halves of the first 3-byte group, and the first and last coefficient of each polynomial.
@pytest.mark.parametrize("i", [0, 1, 255, 256, 511, 512, 767], ids="coefficient {}".format)
@pytest.mark.parametrize(
    "value",
    [pytest.param(KEM.q - 1, id="q - 1"), pytest.param(KEM.q, id="q"), pytest.param(4095, id="4095")],
)
def test_check_ek_modulus_check(ek_only, i, value):
    """CheckEK accepts a coefficient below q and rejects one at or above it, as kyber-py does."""
    modified = set_coefficient(ek_only, i, value)
    assert KEM.CheckEK(modified) == (value < KEM.q)
    assert KEM.CheckEK(modified) == kyber_accepts(modified)


def test_check_ek_ignores_rho(ek_only):
    """The last 32 bytes of ek are the seed rho, not coefficients, so any value is accepted."""
    rho_ff = ek_only[:-32] + b"\xff" * 32
    assert KEM.CheckEK(rho_ff)
    assert kyber_accepts(rho_ff)


@pytest.mark.parametrize(
    "length",
    [
        pytest.param(0, id="empty"),
        pytest.param(L_ek - 1, id="one byte short"),
        pytest.param(L_ek + 1, id="one byte too long"),
    ],
)
def test_encaps_rejects_wrong_length_ek(ps, recipient, length):
    _, B, ek = recipient
    with pytest.raises(HKEFailure):
        ps.Encaps(B, resized(ek, length))


def test_encaps_rejects_ek_failing_modulus_check(ps, recipient):
    _, B, ek = recipient
    with pytest.raises(HKEFailure):
        ps.Encaps(B, set_coefficient(ek, 5, KEM.q))


# --- Invalid ciphertexts: implicit rejection --------------------------------
# Decaps cannot tell that these ciphertexts were modified: it returns a K
# without error, but not the K that the sender derived.


@pytest.mark.parametrize("i", [0, 1, L_c // 2, L_c - 1], ids="byte {}".format)
def test_tampered_c_gives_wrong_key(ps, recipient, encapsulation, i):
    msk, _, _ = recipient
    K, (E_bytes, c) = encapsulation
    K_bad = ps.Decaps((E_bytes, flip(c, i)), msk)
    assert K_bad != K
    assert len(K_bad) == 32


def test_implicit_rejection_is_deterministic(ps, recipient, encapsulation):
    msk, _, _ = recipient
    _, (E_bytes, c) = encapsulation
    tampered = (E_bytes, flip(c, 7))
    assert ps.Decaps(tampered, msk) == ps.Decaps(tampered, msk)


def test_different_valid_E_gives_wrong_key(ps, recipient, encapsulation):
    msk, _, _ = recipient
    K, (_, c) = encapsulation
    other_E = ps.cbytes(12345 * ps.G)
    assert ps.Decaps((other_E, c), msk) != K


def test_negated_E_gives_wrong_key(ps, recipient, encapsulation):
    """-E differs from E only in its prefix, as b*(-E) does from b*E: K_c and K change."""
    msk, _, _ = recipient
    K, (E_bytes, c) = encapsulation
    negated = bytes([E_bytes[0] ^ 1]) + E_bytes[1:]
    assert ps.Decaps((negated, c), msk) != K


def test_ciphertext_for_other_recipient_gives_wrong_key(ps, encapsulation):
    K, ct = encapsulation
    other_msk, _ = ps.KeyGen()
    assert ps.Decaps(ct, other_msk) != K


def test_ciphertexts_cannot_be_mixed(ps, recipient):
    """E from one encapsulation and c from another give neither encapsulation's K."""
    msk, B, ek = recipient
    K1, (E1, c1) = ps.Encaps(B, ek)
    K2, (E2, c2) = ps.Encaps(B, ek)
    K_mixed = ps.Decaps((E1, c2), msk)
    assert K_mixed not in (K1, K2)


def test_ciphertext_of_one_parameter_set_fails_under_the_other():
    """A v1 ciphertext has a 33-byte E, which v2 rejects, and the reverse."""
    msk = bytes(32)
    for ps, other in ((V1, V2), (V2, V1)):
        (_, _, B, ek) = ps.expandDecapsulationKey(msk)
        _, ct = ps.Encaps(ps.cbytes(B), ek)
        with pytest.raises(HKEFailure):
            other.Decaps(ct, msk)


# --- Invalid ciphertexts: explicit failure ----------------------------------
# Decaps fails only on these two format checks.


@pytest.mark.parametrize(
    "length",
    [
        pytest.param(0, id="empty"),
        pytest.param(L_c - 1, id="one byte short"),
        pytest.param(L_c + 1, id="one byte too long"),
    ],
)
def test_wrong_length_c_fails(ps, recipient, encapsulation, length):
    msk, _, _ = recipient
    _, (E_bytes, c) = encapsulation
    with pytest.raises(HKEFailure):
        ps.Decaps((E_bytes, resized(c, length)), msk)


@INVALID_POINTS
def test_invalid_E_fails(ps, bad):
    msk, (B, ek) = ps.KeyGen()
    _, (_, c) = ps.Encaps(B, ek)
    with pytest.raises(HKEFailure):
        ps.Decaps((bad, c), msk)


def test_curves_are_the_specified_ones():
    assert SECP256K1.L_pt == 33 and P521.L_pt == 67
    assert P521.p == 2**521 - 1
