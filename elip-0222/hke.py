"""Reference implementation of HKE (`elip-0222.mediawiki`, Specification).

The ELIP specifies two parameter sets, HKE v1 on secp256k1 and HKE v2 on
P-521, both with ML-KEM-768. Each is an object of this module, `V1` and `V2`,
whose methods correspond one-to-one to the definitions in the ELIP and keep
their names, argument order and step order, so the code can be read side by
side with the pseudocode: `V2.Encaps(B_bytes, ek)` is `Encaps` of HKE v2. A
step that the pseudocode writes as "fail" raises `HKEFailure`.

secp256k1 and the BIP340 tagged hash come from a vendored copy of
secp256k1lab (`secp256k1lab/`), as in the BIP-352 and BIP-374 reference
implementations; P-521 comes from `p521.py`, which `test_p521_acvp.py` checks
against NIST's ACVP vectors. ML-KEM-768 comes from `kyber-py`, which
`test_mlkem_acvp.py` checks against NIST's ACVP test vectors for FIPS 203.
None of them is constant time: this is a reference for checking the
specification, not for handling real secrets.
"""

import hashlib
import secrets
import sys
from pathlib import Path

from kyber_py.ml_kem import ML_KEM_768 as _ML_KEM_768

# p521.py sits next to this file, so an editable install that predates it still finds it;
# prefer the vendored copy of secp256k1lab
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "secp256k1lab/src"))
import p521  # noqa: E402
from secp256k1lab.secp256k1 import FE, G as _G_secp256k1, GE as _GE_secp256k1  # noqa: E402
from secp256k1lab.util import tagged_hash  # noqa: E402


class HKEFailure(Exception):
    """A step of the pseudocode that reads "fail"."""


# --- Notation shared by the parameter sets ----------------------------------


def int_(x: bytes) -> int:
    """`int(x)`: the integer with big-endian encoding `x`."""
    return int.from_bytes(x, "big")


def H(tag: str, x: bytes) -> bytes:
    """Tagged hash `H_t(x) = SHA256(SHA256(t) || SHA256(t) || x)` (BIP340)."""
    return tagged_hash(tag, x)


def expand_message_xmd(msg: bytes, DST: bytes, len_in_bytes: int) -> bytes:
    """`expand_message_xmd` of RFC 9380 (§5.3.1) with SHA-512."""
    b_in_bytes, s_in_bytes = 64, 128
    ell = -(-len_in_bytes // b_in_bytes)
    assert ell <= 255 and len_in_bytes <= 65535 and len(DST) <= 255
    DST_prime = DST + bytes([len(DST)])
    msg_prime = bytes(s_in_bytes) + msg + len_in_bytes.to_bytes(2, "big") + b"\x00" + DST_prime
    b_0 = hashlib.sha512(msg_prime).digest()
    b_i = hashlib.sha512(b_0 + b"\x01" + DST_prime).digest()
    uniform_bytes = b_i
    for i in range(2, ell + 1):
        b_i = hashlib.sha512(bytes(x ^ y for x, y in zip(b_0, b_i)) + bytes([i]) + DST_prime).digest()
        uniform_bytes += b_i
    return uniform_bytes[:len_in_bytes]


def hash_to_field(x: bytes, DST: bytes) -> int:
    """`hash_to_field(x)` of HKE v2: RFC 9380 (§5.2) with count 1 into the
    integers modulo the order `n` of P-521, with `expand_message_xmd` and
    SHA-512, `L = 98`: `int(expand_message_xmd(x, DST, 98)) mod n`."""
    return int_(expand_message_xmd(x, DST, 98)) % p521.n


# --- Curves -----------------------------------------------------------------


class Curve:
    """The group of a parameter set and its encodings (`elip-0222.mediawiki`, Notation)."""

    def __init__(self, name: str, p: int, n: int, G, GE, L_x: int):
        self.name, self.p, self.n, self.G, self.GE = name, p, n, G, GE
        self.L_x = L_x  # bytes of an x coordinate
        self.L_pt = 1 + L_x  # bytes of a compressed point

    def cbytes(self, P) -> bytes:
        """`cbytes(P)`: the compressed SEC1 encoding of `P`, `L_pt` bytes."""
        return P.to_bytes_compressed()

    def xbytes(self, P) -> bytes:
        """`xbytes(P)`: the x coordinate of `P`, `L_x` bytes big-endian."""
        return int(P.x).to_bytes(self.L_x, "big")

    def lift(self, x: bytes):
        """`lift(x)`: the point whose compressed encoding is `x`.

        Returns `None` (failure) unless `|x| = L_pt`, `x[0]` is `0x02` or
        `0x03`, `int(x[1:L_pt]) < p`, and that X coordinate is on the curve.
        Each check is explicit here; the libraries would also reject a bad
        prefix or `X >= p`, but secp256k1lab asserts on the length rather than
        raising.
        """
        if len(x) != self.L_pt or x[0] not in (2, 3) or int_(x[1:]) >= self.p:
            return None
        try:
            return self.GE.from_bytes_compressed(x)
        except ValueError:
            return None


SECP256K1 = Curve("secp256k1", FE.SIZE, _GE_secp256k1.ORDER, _G_secp256k1, _GE_secp256k1, 32)
P521 = Curve("P-521", p521.p, p521.n, p521.G, p521.GE, 66)


# --- KEM interface ----------------------------------------------------------


class KEM:
    """The ELIP's KEM interface, instantiated with ML-KEM-768 (FIPS 203)."""

    L_ek = 1184
    L_c = 1088
    q = 3329

    @staticmethod
    def KeyGen_internal(d: bytes, z: bytes):
        """`KeyGen_internal(d, z) -> (ek, dk)` (FIPS 203, Algorithm 16)."""
        return _ML_KEM_768._keygen_internal(d, z)

    @staticmethod
    def Encaps(ek: bytes):
        """`Encaps(ek) -> (K_q, c)` (FIPS 203, Algorithm 20)."""
        return _ML_KEM_768.encaps(ek)

    @staticmethod
    def Encaps_internal(ek: bytes, m: bytes):
        """`Encaps_internal(ek, m) -> (K_q, c)` (FIPS 203, Algorithm 17)."""
        return _ML_KEM_768._encaps_internal(ek, m)

    @staticmethod
    def Decaps(dk: bytes, c: bytes) -> bytes:
        """`Decaps(dk, c) -> K_q` (FIPS 203, Algorithm 21).

        Returns None if the KEM rejects `c`, which ML-KEM-768 never does for
        `|c| = L_c`: it uses implicit rejection, so a `c` that was not produced
        for this key yields a pseudorandom `K_q` instead of an error.
        """
        return _ML_KEM_768.decaps(dk, c)

    @staticmethod
    def CheckEK(ek: bytes) -> bool:
        """`CheckEK(ek) -> bool`: encapsulation key check (FIPS 203, §7.2).

        Type check `|ek| = L_ek`, then modulus check: every 12-bit coefficient
        in `ek[0 : L_ek - 32]` must be less than `q`.
        """
        if len(ek) != KEM.L_ek:
            return False
        t = ek[: KEM.L_ek - 32]
        for i in range(0, len(t), 3):
            b0, b1, b2 = t[i], t[i + 1], t[i + 2]
            if (b0 | ((b1 & 0x0F) << 8)) >= KEM.q:
                return False
            if ((b1 >> 4) | (b2 << 4)) >= KEM.q:
                return False
        return True


L_ek = KEM.L_ek
L_c = KEM.L_c


# --- Parameter sets ---------------------------------------------------------


class ParameterSet:
    """A parameter set of HKE: its version, curve and KEM, and the functions
    of the Specification. `DeriveScalar` is defined by each parameter set."""

    kem_name = "ML-KEM-768"

    def __init__(self, version: str, curve: Curve):
        self.version, self.curve = version, curve
        self.p, self.n, self.G = curve.p, curve.n, curve.G
        self.L_pt, self.L_x = curve.L_pt, curve.L_x
        self.L_ek, self.L_c = KEM.L_ek, KEM.L_c

    def __repr__(self) -> str:
        return f"HKE {self.version}"

    # Notation

    def cbytes(self, P) -> bytes:
        return self.curve.cbytes(P)

    def xbytes(self, P) -> bytes:
        return self.curve.xbytes(P)

    def lift(self, x: bytes):
        return self.curve.lift(x)

    def tag(self, name: str) -> str:
        return f"ELIP-HKE/{self.version}/{name}"

    def H_kem_d(self, x: bytes) -> bytes:
        return H(self.tag("kem-d"), x)

    def H_kem_z(self, x: bytes) -> bytes:
        return H(self.tag("kem-z"), x)

    def H_ecdh(self, x: bytes) -> bytes:
        return H(self.tag("ecdh"), x)

    def H_seed(self, x: bytes) -> bytes:
        return H(self.tag(f"seed/{self.kem_name}"), x)

    # Key generation

    def expandDecapsulationKey(self, msk: bytes):
        b = self.DeriveScalar(msk)
        if b == 0:
            raise HKEFailure("b = 0")
        B = b * self.G
        (ek, dk) = KEM.KeyGen_internal(self.H_kem_d(msk), self.H_kem_z(msk))
        return (b, dk, B, ek)

    def KeyGen(self):
        msk = secrets.token_bytes(32)  # {0,1}^256
        (_, _, B, ek) = self.expandDecapsulationKey(msk)
        return (msk, (self.cbytes(B), ek))

    # Encapsulation

    def Encaps(self, B_bytes: bytes, ek: bytes):
        e = 1 + secrets.randbelow(self.n - 1)
        m = secrets.token_bytes(32)  # {0,1}^256
        return self.EncapsDerand(B_bytes, ek, e, m)

    def EncapsDerand(self, B_bytes: bytes, ek: bytes, e: int, m: bytes):
        B = self.lift(B_bytes)
        if B is None:
            raise HKEFailure("lift(B_bytes) failed")
        if not KEM.CheckEK(ek):
            raise HKEFailure("ek fails the FIPS 203 encapsulation key check")
        if not 1 <= e <= self.n - 1:
            raise HKEFailure("e is not in [1, n-1]")
        if len(m) != 32:
            raise HKEFailure("|m| != 32")
        E = e * self.G
        E_bytes = self.cbytes(E)
        K_c = self.H_ecdh(self.cbytes(e * B))
        (K_q, c) = KEM.Encaps_internal(ek, m)
        K = self.H_seed(K_q + K_c + c + E_bytes + ek + B_bytes)
        return (K, (E_bytes, c))

    # Decapsulation

    def Decaps(self, ct, msk: bytes) -> bytes:
        (E_bytes, c) = ct
        (b, dk, B, ek) = self.expandDecapsulationKey(msk)
        E = self.lift(E_bytes)
        if E is None:
            raise HKEFailure("lift(E_bytes) failed")
        if len(c) != self.L_c:
            raise HKEFailure("|c| != L_c")
        K_c = self.H_ecdh(self.cbytes(b * E))
        K_q = KEM.Decaps(dk, c)
        if K_q is None:
            raise HKEFailure("KEM.Decaps failed")
        K = self.H_seed(K_q + K_c + c + E_bytes + ek + self.cbytes(B))
        return K


class HKEv1(ParameterSet):
    """HKE v1: secp256k1 and ML-KEM-768."""

    def __init__(self):
        super().__init__("v1", SECP256K1)

    def H_blind(self, x: bytes) -> bytes:
        return H(self.tag("blind"), x)

    def DeriveScalar(self, msk: bytes) -> int:
        return int_(self.H_blind(msk)) % self.n


class HKEv2(ParameterSet):
    """HKE v2: P-521 and ML-KEM-768."""

    def __init__(self):
        super().__init__("v2", P521)

    def DeriveScalar(self, msk: bytes) -> int:
        return self.hash_to_field(msk)

    def hash_to_field(self, x: bytes) -> int:
        return hash_to_field(x, self.tag("blind").encode())


V1 = HKEv1()
V2 = HKEv2()
PARAMETER_SETS = (V1, V2)
