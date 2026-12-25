"""P-521 backend of HKE v2 against NIST's ACVP test vectors.

- KAS-ECC (SP 800-56A): the shared secret `Z` is the x coordinate of `d*Q`,
  the body of `cbytes(e*B)` that HKE v2 hashes into `K_c`, and the public key is `d*G`.
- ECDSA key generation (FIPS 186-5): public keys `d*G`.
- ECDSA public key validation (FIPS 186-5): a point not on the curve and a
  coordinate out of range are rejected, which `lift` must do for x.
"""

import hashlib
import json
from pathlib import Path

import pytest

import p521
from hke import P521, V2

ACVP = Path(__file__).with_name("acvp")
KAS = json.loads((ACVP / "P-521-kas-ecc.json").read_text())
KEYGEN = json.loads((ACVP / "P-521-keyGen.json").read_text())
KEYVER = json.loads((ACVP / "P-521-keyVer.json").read_text())


def i(s: str) -> int:
    return int(s, 16)


def cases(data, keep=lambda t: True):
    tests = [t for g in data["testGroups"] if g["curve"] == "P-521" for t in g["tests"] if keep(t)]
    assert tests
    return pytest.mark.parametrize("t", tests, ids=[f"tc{t['tcId']}" for t in tests])


def server_key_valid(t) -> bool:
    return p521.on_curve(i(t["staticPublicServerX"]), i(t["staticPublicServerY"]))


@cases(KAS, lambda t: t["testPassed"])
def test_kas_shared_secret(t):
    """`Z = x(d_IUT * Q_server)`, as 66 bytes, and the IUT's public key is `d_IUT * G`."""
    d = i(t["staticPrivateIut"])
    Q = p521.GE(i(t["staticPublicServerX"]), i(t["staticPublicServerY"]))
    Z = V2.xbytes(d * Q)
    assert Z == bytes.fromhex(t["z"])
    assert hashlib.sha512(Z).hexdigest().upper() == t["hashZIut"]
    Q_iut = d * P521.G
    assert (Q_iut.x, Q_iut.y) == (i(t["staticPublicIutX"]), i(t["staticPublicIutY"]))
    # The compressed encoding of the server's key decodes to the same point.
    assert P521.lift(P521.cbytes(Q)) == Q


@cases(KAS, lambda t: not t["testPassed"])
def test_kas_failures(t):
    """A failing case has an invalid server key or a `Z` whose hash was changed."""
    if not server_key_valid(t):
        assert "public key" in t["testCaseDisposition"]
        # Its x coordinate is a valid one, so only the full point shows the problem;
        # HKE never decodes uncompressed points.
        with pytest.raises(ValueError):
            p521.GE(i(t["staticPublicServerX"]), i(t["staticPublicServerY"]))
        return
    d = i(t["staticPrivateIut"])
    Q = p521.GE(i(t["staticPublicServerX"]), i(t["staticPublicServerY"]))
    Z = V2.xbytes(d * Q)
    assert Z == bytes.fromhex(t["z"])
    assert hashlib.sha512(Z).hexdigest().upper() != t["hashZIut"]


@cases(KEYGEN)
def test_keygen(t):
    Q = i(t["d"]) * P521.G
    assert (Q.x, Q.y) == (i(t["qx"]), i(t["qy"]))
    assert P521.lift(P521.cbytes(Q)) == Q


@cases(KEYVER)
def test_keyver(t):
    """`on_curve` and the point constructor agree with ACVP's public key validation."""
    x, y = i(t["qx"]), i(t["qy"])
    assert p521.on_curve(x, y) == t["testPassed"]
    if t["testPassed"]:
        Q = p521.GE(x, y)
        assert P521.lift(P521.cbytes(Q)) == Q
    else:
        with pytest.raises(ValueError):
            p521.GE(x, y)
        if x >= p521.p:
            # An out-of-range x has no 66-byte encoding below p: lift rejects it.
            assert P521.lift(b"\x02" + x.to_bytes(66, "big")) is None
