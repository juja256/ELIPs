"""The NIST curve P-521, for HKE v2 (`elip-0222.mediawiki`, Notation).

A minimal, readable implementation in the style of secp256k1lab: points in
affine coordinates with an explicit point at infinity, scalar multiplication
by double-and-add in Jacobian coordinates, and the compressed SEC1 encoding.
It is not constant time and is meant for checking the specification only.
`test_p521_acvp.py` checks it against NIST's ACVP vectors for P-521.

Curve parameters: FIPS 186-5 and NIST SP 800-186, §3.2.1.5 (P-521).
"""

# The field prime p = 2^521 - 1, the curve y^2 = x^3 - 3x + b, and the order n of G.
p = 2**521 - 1
a = p - 3
b = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
n = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
Gx = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
Gy = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650

L_x = 66  # bytes of an x coordinate (or of a scalar)


def on_curve(x: int, y: int) -> bool:
    """Whether `(x, y)`, with both coordinates in `[0, p)`, is a point of the curve."""
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x + a * x + b)) % p == 0


class GE:
    """A point of P-521: affine `(x, y)`, or the point at infinity."""

    def __init__(self, x: int | None = None, y: int | None = None):
        if x is None:
            self.infinity = True
            self.x = self.y = None
        else:
            if not on_curve(x, y):
                raise ValueError("not a point of P-521")
            self.infinity = False
            self.x, self.y = x, y

    def __eq__(self, other) -> bool:
        if not isinstance(other, GE):
            return NotImplemented
        if self.infinity or other.infinity:
            return self.infinity and other.infinity
        return (self.x, self.y) == (other.x, other.y)

    def __neg__(self) -> "GE":
        return self if self.infinity else GE(self.x, (p - self.y) % p)

    def __add__(self, other: "GE") -> "GE":
        return _to_affine(_add(_to_jacobian(self), _to_jacobian(other)))

    def __rmul__(self, k: int) -> "GE":
        """`k*P`, for any integer `k` (reduced modulo the order n)."""
        k %= n
        R = (1, 1, 0)  # infinity in Jacobian coordinates
        P = _to_jacobian(self)
        for bit in bin(k)[2:]:
            R = _double(R)
            if bit == "1":
                R = _add(R, P)
        return _to_affine(R)

    def to_bytes_compressed(self) -> bytes:
        """The 67-byte compressed SEC1 encoding: `0x02` or `0x03` by the parity of y, then x."""
        assert not self.infinity
        return bytes([2 + (self.y & 1)]) + self.x.to_bytes(L_x, "big")

    def to_bytes_uncompressed(self) -> bytes:
        """The 133-byte uncompressed SEC1 encoding: `0x04`, x, y."""
        assert not self.infinity
        return b"\x04" + self.x.to_bytes(L_x, "big") + self.y.to_bytes(L_x, "big")

    @staticmethod
    def from_bytes_compressed(data: bytes) -> "GE":
        """Inverse of `to_bytes_compressed`; raises `ValueError` on any other input.

        Rejects a length other than 67, a prefix other than `0x02` or `0x03`, an
        x coordinate of `p` or more (which is not reduced), and an x coordinate
        that is not on the curve.
        """
        if len(data) != 1 + L_x or data[0] not in (2, 3):
            raise ValueError("not a compressed P-521 encoding")
        x = int.from_bytes(data[1:], "big")
        if x >= p:
            raise ValueError("x coordinate not below p")
        rhs = (x * x * x + a * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)  # square root, since p = 3 mod 4
        if y * y % p != rhs:
            raise ValueError("x coordinate not on the curve")
        if (y & 1) != data[0] - 2:
            y = p - y
        return GE(x, y)


G = GE(Gx, Gy)


# --- Jacobian arithmetic: (X, Y, Z) is the affine point (X/Z^2, Y/Z^3); Z = 0 is infinity.


def _to_jacobian(P: GE):
    return (1, 1, 0) if P.infinity else (P.x, P.y, 1)


def _to_affine(P) -> GE:
    X, Y, Z = P
    if Z == 0:
        return GE()
    zi = pow(Z, -1, p)
    zi2 = zi * zi % p
    return GE(X * zi2 % p, Y * zi2 * zi % p)


def _double(P):
    X, Y, Z = P
    if Z == 0 or Y == 0:
        return (1, 1, 0)
    # a = -3: M = 3 (X - Z^2)(X + Z^2)
    Z2 = Z * Z % p
    M = 3 * (X - Z2) * (X + Z2) % p
    Y2 = Y * Y % p
    S = 4 * X * Y2 % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y2 * Y2) % p
    Z3 = 2 * Y * Z % p
    return (X3, Y3, Z3)


def _add(P, Q):
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    if Z1 == 0:
        return Q
    if Z2 == 0:
        return P
    Z1Z1 = Z1 * Z1 % p
    Z2Z2 = Z2 * Z2 % p
    U1 = X1 * Z2Z2 % p
    U2 = X2 * Z1Z1 % p
    S1 = Y1 * Z2 * Z2Z2 % p
    S2 = Y2 * Z1 * Z1Z1 % p
    if U1 == U2:
        return _double(P) if S1 == S2 else (1, 1, 0)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H2 = H * H % p
    H3 = H * H2 % p
    U1H2 = U1 * H2 % p
    X3 = (R * R - H3 - 2 * U1H2) % p
    Y3 = (R * (U1H2 - X3) - S1 * H3) % p
    Z3 = H * Z1 * Z2 % p
    return (X3, Y3, Z3)
