from io import BytesIO

import hke
import pytest

from nonce import (
    HKE, decode_hke_nonce, decode_placeholder, encode_hke_nonce, encode_placeholder,
    introspected_nonce, parse_nonce, read_nonce, recover_hke_seed, simplicity_nonce_hash_input,
    validate_output_nonce,
)

S = hke.SECP256K1  # classical nonces stay secp256k1 points
FORMS = [(0, 1), (1, 33), (2, 33), (3, 33), (4, 1155), (5, 1155), (6, 1251), (7, 1251)]


def test_deployed_parameter_set():
    assert HKE is hke.V2
    assert (HKE.L_pt, HKE.L_c, HKE.L_ek) == (67, 1088, 1184)


@pytest.mark.parametrize("prefix,length", FORMS)
def test_field_boundaries(prefix, length):
    raw = bytes([prefix]) + bytes(length - 1)
    next_field = bytes.fromhex("160014")
    stream = BytesIO(raw + next_field)
    assert read_nonce(stream) == raw
    assert stream.read() == next_field
    assert parse_nonce(raw) == raw
    for malformed in (raw[:-1], raw + b"\x00"):
        with pytest.raises(ValueError):
            parse_nonce(malformed)


def test_unknown_prefixes():
    # Value/asset commitment tags are not nonce tags, nor are SEC1 65-byte keys.
    for prefix in range(8, 256):
        with pytest.raises(ValueError, match="prefix"):
            parse_nonce(bytes([prefix]) + bytes(32))
    for prefix in (4, 6, 7):
        with pytest.raises(ValueError, match="truncated"):
            parse_nonce(bytes([prefix]) + bytes(64))
    # Nor is a 1121-byte HKE nonce of an earlier draft, with a secp256k1 E.
    with pytest.raises(ValueError, match="truncated"):
        parse_nonce(b"\x04" + bytes(32 + HKE.L_c))


@pytest.mark.parametrize("scalar", [1, HKE.n - 1], ids=["even Y", "odd Y"])
def test_point_projection_and_placeholder(scalar):
    point = HKE.cbytes(scalar * HKE.G)
    c, ek = bytes(HKE.L_c), bytes(HKE.L_ek)
    nonce = encode_hke_nonce(point, c)
    placeholder = encode_placeholder(point, ek)
    assert len(nonce) == 1155 and nonce[0] == point[0] + 2
    assert len(placeholder) == 1251 and placeholder[0] == point[0] + 4
    assert decode_hke_nonce(nonce) == (point, c)
    assert decode_placeholder(placeholder) == (point, ek)
    assert HKE.lift(decode_hke_nonce(nonce)[0]) == scalar * HKE.G
    with pytest.raises(ValueError):
        decode_hke_nonce(placeholder)
    with pytest.raises(ValueError):
        decode_placeholder(nonce)


def test_encoder_rejects_wrong_shapes():
    point = HKE.cbytes(HKE.G)
    for encode, length in ((encode_hke_nonce, HKE.L_c), (encode_placeholder, HKE.L_ek)):
        for bad_point in (b"", point[:-1], b"\x04" + point[1:], point + bytes(32), S.cbytes(S.G)):
            with pytest.raises(ValueError):
                encode(bad_point, bytes(length))
        for bad_length in (length - 1, length + 1):
            with pytest.raises(ValueError):
                encode(point, bytes(bad_length))


@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("explicit", [False, True])
def test_output_validity(active, explicit):
    for prefix, length in FORMS:
        raw = bytes([prefix]) + bytes(length - 1)
        if prefix >= 6 or (prefix in (4, 5) and (not active or explicit)):
            with pytest.raises(ValueError):
                validate_output_nonce(raw, hke_active=active, explicit_value=explicit)
        else:
            validate_output_nonce(raw, hke_active=active, explicit_value=explicit)


def test_hash_commits_to_ciphertext_and_preserves_old_encodings():
    point = HKE.cbytes(HKE.G)
    a = encode_hke_nonce(point, bytes(HKE.L_c))
    b = encode_hke_nonce(point, bytes(HKE.L_c - 1) + b"\x01")
    assert decode_hke_nonce(a)[0] == decode_hke_nonce(b)[0]
    assert len(simplicity_nonce_hash_input(a)) == 99
    assert simplicity_nonce_hash_input(a)[:67] == a[:67]
    assert simplicity_nonce_hash_input(a) != simplicity_nonce_hash_input(b)
    for raw in (b"\x00", b"\x01" + bytes(32), S.cbytes(S.G), S.cbytes((S.n - 1) * S.G)):
        assert simplicity_nonce_hash_input(raw) == raw
    with pytest.raises(ValueError):
        simplicity_nonce_hash_input(encode_placeholder(point, bytes(HKE.L_ek)))


def test_introspection_exposes_E_but_not_c():
    point = HKE.cbytes((HKE.n - 1) * HKE.G)
    a = encode_hke_nonce(point, bytes(HKE.L_c))
    b = encode_hke_nonce(point, bytes(HKE.L_c - 1) + b"\x01")
    assert introspected_nonce(a) == introspected_nonce(b) == a[:67]
    assert introspected_nonce(a)[0] == point[0] + 2 and len(introspected_nonce(a)) <= 520
    for raw in (b"\x00", b"\x01" + bytes(32), S.cbytes(S.G)):
        assert introspected_nonce(raw) == raw


def test_invalid_point_is_consensus_valid_but_unrecoverable():
    # x = 3 is not the x coordinate of a point of P-521 (x = 0, 1 and 2 are).
    raw = b"\x04" + (3).to_bytes(66, "big") + bytes(HKE.L_c)
    validate_output_nonce(raw, hke_active=True, explicit_value=False)
    assert recover_hke_seed(raw, bytes(32)) is None
    assert recover_hke_seed(raw[:-1], bytes(32)) is None


def test_modified_ciphertext_returns_a_different_seed():
    msk = bytes(32)
    _, _, B, ek = HKE.expandDecapsulationKey(msk)
    K, (E_bytes, c) = HKE.EncapsDerand(HKE.cbytes(B), ek, 1, bytes(32))
    modified = bytes([c[0] ^ 1]) + c[1:]
    assert recover_hke_seed(encode_hke_nonce(E_bytes, c), msk) == K
    assert recover_hke_seed(encode_hke_nonce(E_bytes, modified), msk) != K


def test_local_failures_are_not_hidden(monkeypatch):
    raw = encode_hke_nonce(HKE.cbytes(HKE.G), bytes(HKE.L_c))
    with pytest.raises(ValueError, match="msk"):
        recover_hke_seed(raw, b"")

    def fail(_):
        raise hke.HKEFailure("local derivation failure")

    monkeypatch.setattr(HKE, "expandDecapsulationKey", fail)
    with pytest.raises(hke.HKEFailure, match="local derivation"):
        recover_hke_seed(raw, bytes(32))
