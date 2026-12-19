"""Courbes de Weierstrass y^2 = x^3 + a*x + b en coordonnees affines (secp256k1, P-256)."""

from dataclasses import dataclass
from typing import Optional

from .field import inv_mod

# Point affine (x, y), ou None pour le point a l'infini O
Point = Optional[tuple[int, int]]
INFINITY: Point = None


@dataclass(frozen=True)
class WeierstrassCurve:
    name: str
    p: int
    a: int
    b: int
    G: tuple[int, int]   # point de base
    n: int               # ordre de G
    h: int               # cofacteur

    def is_on_curve(self, P: Point) -> bool:
        """Verifie y^2 = x^3 + a*x + b mod p."""
        if P is None:
            return True
        x, y = P
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, P: Point) -> Point:
        """Oppose : -(x, y) = (x, -y)."""
        if P is None:
            return None
        x, y = P
        return (x, (-y) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        """Addition P + Q (corde) : λ = (y2 - y1) / (x2 - x1)."""
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        p = self.p
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None          # P + (-P) = O
            return self.double(P)    # P = Q
        lam = ((y2 - y1) * inv_mod(x2 - x1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def double(self, P: Point) -> Point:
        """Doublement 2P (tangente) : λ = (3*x1^2 + a) / (2*y1)."""
        if P is None:
            return None
        x1, y1 = P
        p = self.p
        if y1 % p == 0:
            return None
        lam = ((3 * x1 * x1 + self.a) * inv_mod(2 * y1, p)) % p
        x3 = (lam * lam - 2 * x1) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul(self, k: int, P: Point) -> Point:
        """k*P par double-and-add (le temps depend des bits de k)."""
        if k < 0:
            return self.mul(-k, self.neg(P))
        R: Point = None
        for bit in bin(k)[2:]:
            R = self.double(R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def mul_ladder(self, k: int, P: Point, bits: int = 256) -> Point:
        """k*P par echelle de Montgomery (une addition et un doublement par bit)."""
        R0: Point = None
        R1: Point = P
        for i in reversed(range(bits)):
            if (k >> i) & 1:
                R0, R1 = self.add(R0, R1), self.double(R1)
            else:
                R0, R1 = self.double(R0), self.add(R0, R1)
        return R0


# secp256k1 : y^2 = x^3 + 7, p = 2^256 - 2^32 - 977
SECP256K1 = WeierstrassCurve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    G=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
)

# NIST P-256 : utilisee pour tester avec les vecteurs de la RFC 6979
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256 = WeierstrassCurve(
    name="P-256",
    p=_P256_P,
    a=_P256_P - 3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)
