"""Generate the HKE test vectors: `vectors_v1.json` for HKE v1 and
`vectors_v2.json` for HKE v2.

All inputs are derived from fixed labels, so the output is reproducible:

    .venv/bin/python gen_vectors.py
"""

import hashlib
import json
from pathlib import Path

from kyber_py.ml_kem import ML_KEM_512, ML_KEM_1024

from hke import KEM, V1, V2, HKEFailure, ParameterSet, SECP256K1, hash_to_field

HERE = Path(__file__).parent
VECTORS = {V1: HERE / "vectors_v1.json", V2: HERE / "vectors_v2.json"}


def label(ps: ParameterSet, s: str) -> bytes:
    return hashlib.sha256(f"ELIP-HKE/{ps.version} test vector/{s}".encode()).digest()


def scalar(ps: ParameterSet, s: str) -> int:
    """A scalar in [1, n-1] from a fixed label.

    v1 keeps its published derivation, one 32-byte label modulo n - 1, which
    already covers its n. v2 uses `hash_to_field` of RFC 9380, the function
    that derives `b` in HKE v2, with its own `DST`, so that its scalars cover
    all 521 bits of n.
    """
    if ps is V1:
        return int.from_bytes(label(ps, s), "big") % (ps.n - 1) + 1
    e = hash_to_field(s.encode(), f"ELIP-HKE/{ps.version} test vector".encode())
    assert e != 0
    return e


def h(x: bytes) -> str:
    return x.hex()


def hs(ps: ParameterSet, x: int) -> str:
    """A scalar as `L_x` bytes big-endian: 32 for v1, 66 for v2."""
    return x.to_bytes(ps.L_x, "big").hex()


def flip(data: bytes, i: int) -> bytes:
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1 :]


def set_coefficient(ek: bytes, i: int, value: int) -> bytes:
    """Overwrite the `i`-th 12-bit coefficient of `ek` (ByteEncode_12 layout)."""
    ek = bytearray(ek)
    j = 3 * (i // 2)
    if i % 2 == 0:
        ek[j] = value & 0xFF
        ek[j + 1] = (ek[j + 1] & 0xF0) | (value >> 8)
    else:
        ek[j + 1] = (ek[j + 1] & 0x0F) | ((value & 0x0F) << 4)
        ek[j + 2] = value >> 4
    return bytes(ek)


def ek_from_coefficients(coefficients: list[int], rho: bytes) -> bytes:
    """An `ek` with the given 768 coefficients, followed by `rho`."""
    ek = bytes(KEM.L_ek - 32) + rho
    for i, value in enumerate(coefficients):
        ek = set_coefficient(ek, i, value)
    return ek


def K_c(ps: ParameterSet, P) -> bytes:
    """The classical shared secret of the point `P` of the ECDH: `H_ecdh(cbytes(P))`."""
    return ps.H_ecdh(ps.cbytes(P))


def hybrid(P) -> bytes:
    """The SEC1 hybrid encoding of `P`: prefix 0x06 or 0x07 by the parity of Y."""
    return bytes([6 + (int(P.y) & 1)]) + P.to_bytes_uncompressed()[1:]


def valid_vector(ps: ParameterSet, comment: str, msk: bytes, e: int, m: bytes) -> dict:
    (b, dk, B, ek) = ps.expandDecapsulationKey(msk)
    K, (E_bytes, c) = ps.EncapsDerand(ps.cbytes(B), ek, e, m)
    assert ps.Decaps((E_bytes, c), msk) == K
    return {
        "comment": comment,
        "given": {"msk": h(msk), "e": hs(ps, e), "m": h(m)},
        "expected": {
            "b": hs(ps, b),
            "B": h(ps.cbytes(B)),
            "ek": h(ek),
            "dk": h(dk),
            "E_bytes": h(E_bytes),
            "c": h(c),
            "K_c": h(K_c(ps, b * ps.lift(E_bytes))),
            "K_q": h(KEM.Decaps(dk, c)),
            "K": h(K),
        },
    }


def encaps_valid_vector(ps: ParameterSet, comment: str, B: bytes, ek: bytes, e: int, m: bytes) -> dict:
    K, (E_bytes, c) = ps.EncapsDerand(B, ek, e, m)
    return {
        "comment": comment,
        "given": {"B": h(B), "ek": h(ek), "e": hs(ps, e), "m": h(m)},
        "expected": {
            "E_bytes": h(E_bytes),
            "c": h(c),
            "K_c": h(K_c(ps, e * ps.lift(B))),
            "K_q": h(KEM.Encaps_internal(ek, m)[0]),
            "K": h(K),
        },
    }


def rejection_vector(ps: ParameterSet, comment: str, msk: bytes, E_bytes: bytes, c: bytes, K_honest: str) -> dict:
    (b, dk, _, _) = ps.expandDecapsulationKey(msk)
    K = ps.Decaps((E_bytes, c), msk)
    assert h(K) != K_honest
    return {
        "comment": comment,
        "given": {"msk": h(msk), "E_bytes": h(E_bytes), "c": h(c)},
        "expected": {
            "K_c": h(K_c(ps, b * ps.lift(E_bytes))),
            "K_q": h(KEM.Decaps(dk, c)),
            "K": h(K),
        },
    }


def decaps_failure_vector(ps: ParameterSet, comment: str, msk: bytes, E_bytes: bytes, c: bytes) -> dict:
    try:
        ps.Decaps((E_bytes, c), msk)
    except HKEFailure:
        return {"comment": comment, "given": {"msk": h(msk), "E_bytes": h(E_bytes), "c": h(c)}}
    raise AssertionError(f"Decaps did not fail: {comment}")


def encaps_failure_vector(ps: ParameterSet, comment: str, B: bytes, ek: bytes, e: int, m: bytes) -> dict:
    try:
        ps.EncapsDerand(B, ek, e, m)
    except HKEFailure:
        return {"comment": comment, "given": {"B": h(B), "ek": h(ek), "e": hs(ps, e), "m": h(m)}}
    raise AssertionError(f"EncapsDerand did not fail: {comment}")


def x_starts_with_zero(ps: ParameterSet, P) -> bool:
    return ps.cbytes(P)[1] == 0


def x_starts_with_two_zeros(ps: ParameterSet, P) -> bool:
    return ps.xbytes(P)[:2] == b"\x00\x00"


def compressed(ps: ParameterSet, X: int) -> bytes:
    return b"\x02" + X.to_bytes(ps.L_x, "big")


def x_not_on_curve(ps: ParameterSet) -> bytes:
    X = 0
    while ps.lift(compressed(ps, X)) is not None:
        X += 1
    return compressed(ps, X)


def x_ge_p(ps: ParameterSet) -> bytes:
    """A compressed encoding with X >= p whose X - p is a valid x coordinate,
    so an implementation that reduces X mod p instead of rejecting it accepts it."""
    X = ps.p
    while ps.lift(compressed(ps, X - ps.p)) is None:
        X += 1
    return compressed(ps, X)


def invalid_encodings(ps: ParameterSet, P_bytes: bytes) -> list[tuple[str, bytes]]:
    """Byte strings that `lift` must reject, each made from the valid encoding `P_bytes`."""
    P = ps.lift(P_bytes)
    L, Lu = ps.L_pt, 2 * ps.L_x + 1
    cases = [
        ("empty", b""),
        ("point at infinity (0x00)", b"\x00"),
        ("prefix 0x04", b"\x04" + P_bytes[1:]),
        (f"uncompressed ({Lu} bytes)", P.to_bytes_uncompressed()),
        (f"hybrid ({Lu} bytes)", hybrid(P)),
        (f"{L - 1} bytes", P_bytes[: L - 1]),
        (f"{L + 1} bytes", P_bytes + b"\x00"),
        ("x = p + 1, which must not be reduced to the valid x = 1", x_ge_p(ps)),
        ("x not on the curve", x_not_on_curve(ps)),
    ]
    if ps is V1:
        cases += [
            ("x only (32 bytes), the BIP340 encoding", P_bytes[1:]),
            ("33 zero bytes, which BIP327 decodes as the point at infinity", bytes(33)),
        ]
    else:
        k = int.from_bytes(x_ge_p(ps)[1:], "big") - ps.p
        assert k == 0  # x = 0 is on P-521
        cases[7] = ("x = p, which must not be reduced to the valid x = 0", x_ge_p(ps))
        masked = bytes([P_bytes[0], P_bytes[1] | 0x80]) + P_bytes[2:]
        cases += [
            ("x with bit 527 set, which must not be masked to the valid x of 521 bits", masked),
            ("x only (66 bytes)", P_bytes[1:]),
            ("67 zero bytes", bytes(L)),
            ("a valid secp256k1 point (33 bytes), which must not be read as a point of another curve",
             SECP256K1.cbytes(3 * SECP256K1.G)),
        ]
    return cases


def leading_zero_vectors(ps: ParameterSet, msk: list[bytes]) -> list[dict]:
    """Vectors whose values start with zero bytes, found by trying i = 0, 1, ..."""
    G = ps.G
    if ps is V1:
        # The x coordinate of B, E and e*B, respectively, starts with a zero byte,
        # which an encoding of x in fewer than 32 bytes drops; and K_c and K_q,
        # respectively, start with a zero byte, which an implementation that does
        # not handle them as fixed 32-byte strings may lose.
        msk_lz = label(ps, "msk/844")
        e_lz_E = scalar(ps, "e/x(E)/1136")
        e_lz_eB = scalar(ps, "e/x(e*B)/167")
        e_lz_Kc = scalar(ps, "e/K_c/167")
        m_lz_Kq = label(ps, "m/K_q/100")
        assert x_starts_with_zero(ps, ps.expandDecapsulationKey(msk_lz)[2])
        assert x_starts_with_zero(ps, e_lz_E * G)
        assert x_starts_with_zero(ps, e_lz_eB * ps.expandDecapsulationKey(msk[2])[2])
        assert K_c(ps, e_lz_Kc * ps.expandDecapsulationKey(msk[2])[2])[0] == 0
        assert KEM.Encaps_internal(ps.expandDecapsulationKey(msk[1])[3], m_lz_Kq)[0][0] == 0
        return [
            valid_vector(ps, "x(B) starts with a zero byte", msk_lz, scalar(ps, "e/5"), label(ps, "m/5")),
            valid_vector(ps, "x(E) starts with a zero byte", msk[1], e_lz_E, label(ps, "m/6")),
            valid_vector(ps, "x(e*B) starts with a zero byte", msk[2], e_lz_eB, label(ps, "m/7")),
            valid_vector(ps, "K_c starts with a zero byte", msk[2], e_lz_Kc, label(ps, "m/8")),
            valid_vector(ps, "K_q starts with a zero byte", msk[1], scalar(ps, "e/9"), m_lz_Kq),
        ]
    # The 66-byte x coordinate of B, E and e*B, respectively, starts with two zero
    # bytes, which an encoding of x in fewer than 66 bytes drops; and K_c and K_q,
    # respectively, start with a zero byte, as in v1.
    msk_lz = label(ps, "msk/822")
    e_lz_E = scalar(ps, "e/x(E)/285")
    e_lz_eB = scalar(ps, "e/x(e*B)/34")
    e_lz_Kc = scalar(ps, "e/K_c/606")
    m_lz_Kq = label(ps, "m/K_q/184")
    assert x_starts_with_two_zeros(ps, ps.expandDecapsulationKey(msk_lz)[2])
    assert x_starts_with_two_zeros(ps, e_lz_E * G)
    assert x_starts_with_two_zeros(ps, e_lz_eB * ps.expandDecapsulationKey(msk[2])[2])
    assert K_c(ps, e_lz_Kc * ps.expandDecapsulationKey(msk[2])[2])[0] == 0
    assert KEM.Encaps_internal(ps.expandDecapsulationKey(msk[1])[3], m_lz_Kq)[0][0] == 0
    return [
        valid_vector(ps, "x(B) starts with two zero bytes", msk_lz, scalar(ps, "e/5"), label(ps, "m/5")),
        valid_vector(ps, "x(E) starts with two zero bytes", msk[1], e_lz_E, label(ps, "m/6")),
        valid_vector(ps, "x(e*B) starts with two zero bytes", msk[2], e_lz_eB, label(ps, "m/7")),
        valid_vector(ps, "K_c starts with a zero byte", msk[2], e_lz_Kc, label(ps, "m/8")),
        valid_vector(ps, "K_q starts with a zero byte", msk[1], scalar(ps, "e/9"), m_lz_Kq),
    ]


def generate(ps: ParameterSet) -> dict:
    n, G = ps.n, ps.G
    msk = [label(ps, f"msk/{i}") for i in range(3)]

    # KeyGen, EncapsDerand and Decaps end to end.
    valid = [
        valid_vector(ps, "pseudorandom inputs", msk[0], scalar(ps, "e/0"), label(ps, "m/0")),
        valid_vector(ps, "pseudorandom inputs, another recipient", msk[1], scalar(ps, "e/1"), label(ps, "m/1")),
        valid_vector(ps, "smallest e: e = 1, so E = G", msk[2], 1, label(ps, "m/2")),
        valid_vector(ps, "largest e: e = n - 1, so E = -G", msk[2], n - 1, label(ps, "m/3")),
        valid_vector(ps, "all-zero m", msk[0], scalar(ps, "e/4"), bytes(32)),
        *leading_zero_vectors(ps, msk),
    ]
    if ps is V2:
        # Half of all x coordinates of P-521 start with 0x00 and half with 0x01; an
        # encoding in 65 bytes loses the 0x01. Some vector has each for B and E, and
        # some vector has each parity of the y coordinate of e*B, which K_c hashes.
        for key in ("B", "E_bytes"):
            first = {bytes.fromhex(v["expected"][key])[1] for v in valid}
            assert first == {0, 1}, (key, first)
        shared = [ps.cbytes(int(v["expected"]["b"], 16) * ps.lift(bytes.fromhex(v["expected"]["E_bytes"]))) for v in valid]
        assert {P[0] for P in shared} == {2, 3} and {P[1] for P in shared} == {0, 1}
        # Pseudorandom e cover all 521 bits, not just the low 256.
        assert all(int(v["given"]["e"], 16).bit_length() > 500 for v in valid[:2] + valid[4:])

    # The other groups change the first valid vector, so read back its values.
    given0, expected0, expected1 = valid[0]["given"], valid[0]["expected"], valid[1]["expected"]
    e0, m0 = int(given0["e"], 16), bytes.fromhex(given0["m"])
    B0, ek0 = bytes.fromhex(expected0["B"]), bytes.fromhex(expected0["ek"])
    E0, c0, K0 = bytes.fromhex(expected0["E_bytes"]), bytes.fromhex(expected0["c"]), expected0["K"]
    E1, c1 = bytes.fromhex(expected1["E_bytes"]), bytes.fromhex(expected1["c"])

    # EncapsDerand alone, on an ek that KeyGen does not produce. Each 3-byte group packs
    # q - 1 = 0xd00 next to q - 2 = 0xcff, in both orders, so every bit that a misdecoded
    # q - 1 could pick up from its neighbour is one, and pushes it to q or more.
    q = KEM.q
    encaps_valid = [
        encaps_valid_vector(
            ps,
            "largest valid ek: each 3-byte group packs q - 1 next to q - 2, rho is all 0xff",
            B0, ek_from_coefficients([q - 1, q - 2, q - 2, q - 1] * 192, b"\xff" * 32), e0, m0,
        ),
    ]

    # Decaps succeeds but returns a K unrelated to the sender's.
    def rejected(comment, E_bytes=E0, c=c0):
        return rejection_vector(ps, comment, msk[0], E_bytes, c, K0)

    implicit_rejection = [
        rejected("first valid vector with the first bit of c flipped", c=flip(c0, 0)),
        rejected("first valid vector with a bit in the last byte of c flipped", c=flip(c0, KEM.L_c - 1)),
        rejected("first valid vector with E replaced by another valid point, 3*G", E_bytes=ps.cbytes(3 * G)),
        rejected("first valid vector with E taken from the second valid vector", E_bytes=E1),
        rejected("second valid vector decapsulated by the first recipient", E_bytes=E1, c=c1),
    ]

    # Decaps must fail.
    def decaps_fails(comment, E_bytes=E0, c=c0):
        return decaps_failure_vector(ps, comment, msk[0], E_bytes, c)

    decaps_failure = [
        *(decaps_fails(f"E_bytes: {what}", E_bytes=bad) for what, bad in invalid_encodings(ps, E0)),
        decaps_fails("c: one byte short", c=c0[:-1]),
        decaps_fails("c: one byte too long", c=c0 + b"\x00"),
    ]

    # EncapsDerand must fail.
    def encaps_fails(comment, B=B0, ek=ek0, e=e0, m=m0):
        return encaps_failure_vector(ps, comment, B, ek, e, m)

    # Valid keys of the other ML-KEM parameter sets, which an implementation that
    # picks the parameter set from |ek| would accept.
    ek_512 = ML_KEM_512._keygen_internal(label(ps, "ML-KEM-512/d"), label(ps, "ML-KEM-512/z"))[0]
    ek_1024 = ML_KEM_1024._keygen_internal(label(ps, "ML-KEM-1024/d"), label(ps, "ML-KEM-1024/z"))[0]

    def coefficient(i, value):
        return set_coefficient(ek0, i, value)

    e_max = 2 ** (8 * ps.L_x) - 1
    encaps_failure = [
        encaps_fails("ek: coefficient 0 = q (first half of a 3-byte group)", ek=coefficient(0, q)),
        encaps_fails("ek: coefficient 0 = 4095, the largest 12-bit value", ek=coefficient(0, 4095)),
        encaps_fails("ek: coefficient 1 = q (second half of a 3-byte group)", ek=coefficient(1, q)),
        encaps_fails("ek: coefficient 1 = 4095, the largest 12-bit value", ek=coefficient(1, 4095)),
        encaps_fails("ek: coefficient 255 = q (last of polynomial 0)", ek=coefficient(255, q)),
        encaps_fails("ek: coefficient 256 = q (first of polynomial 1)", ek=coefficient(256, q)),
        encaps_fails("ek: coefficient 511 = q (last of polynomial 1)", ek=coefficient(511, q)),
        encaps_fails("ek: coefficient 512 = q (first of polynomial 2)", ek=coefficient(512, q)),
        encaps_fails("ek: coefficient 767 = q (last of polynomial 2)", ek=coefficient(767, q)),
        encaps_fails("ek: one byte short", ek=ek0[:-1]),
        encaps_fails("ek: one byte too long", ek=ek0 + b"\x00"),
        encaps_fails("ek: a valid ML-KEM-512 key (800 bytes)", ek=ek_512),
        encaps_fails("ek: a valid ML-KEM-1024 key (1568 bytes)", ek=ek_1024),
        *(encaps_fails(f"B: {what}", B=bad) for what, bad in invalid_encodings(ps, B0)),
        encaps_fails("e: 0", e=0),
        encaps_fails("e: n, the group order", e=n),
        encaps_fails("e: n + 1, which must not be reduced to e = 1", e=n + 1),
        encaps_fails(f"e: 2^{8 * ps.L_x} - 1, the largest {ps.L_x}-byte value", e=e_max),
        encaps_fails("m: one byte short", m=m0[:-1]),
        encaps_fails("m: one byte too long", m=m0 + b"\x00"),
    ]

    return {
        "scheme": f"ELIP-HKE/{ps.version}",
        "encoding": f"byte strings and scalars are lowercase hex; scalars are {ps.L_x}-byte big-endian",
        "layout": "each vector has the inputs in given and the values to compute in expected; *_failure vectors have no expected, the call must fail",
        "valid": valid,
        "encaps_valid": encaps_valid,
        "implicit_rejection": implicit_rejection,
        "decaps_failure": decaps_failure,
        "encaps_failure": encaps_failure,
    }


if __name__ == "__main__":
    for ps, path in VECTORS.items():
        path.write_text(json.dumps(generate(ps), indent=2) + "\n")
        print(f"wrote {path}")
