"""Ed25519 selon la RFC 8032 : clamping, signature (R, S), verification avec cofacteur."""

import hashlib
import secrets

from . import edwards as ed
from .edwards import COFACTOR, L, B


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def sha512_mod_l(data: bytes) -> int:
    """SHA-512 lu en little-endian, reduit modulo L."""
    return int.from_bytes(sha512(data), "little") % L


def clamp(h32: bytes) -> int:
    """3 bits de poids faible a 0, bit 255 a 0, bit 254 a 1."""
    a = bytearray(h32)
    a[0] &= 0b11111000
    a[31] &= 0b01111111
    a[31] |= 0b01000000
    return int.from_bytes(a, "little")


def expand_secret(sk: bytes) -> tuple[int, bytes]:
    """Retourne (s, prefix) a partir de la cle secrete de 32 octets."""
    if len(sk) != 32:
        raise ValueError("une cle secrete Ed25519 fait 32 octets")
    h = sha512(sk)
    return clamp(h[:32]), h[32:]


def generate_private_key() -> bytes:
    return secrets.token_bytes(32)


def public_key(sk: bytes) -> bytes:
    """A = s*B, encode sur 32 octets."""
    s, _ = expand_secret(sk)
    return ed.encode_point(ed.mul(s, B))


def generate_keypair() -> tuple[bytes, bytes]:
    sk = generate_private_key()
    return sk, public_key(sk)


class SigningKey:
    """Cle de signature : A est calculee une seule fois, a partir du secret, jamais fournie."""

    def __init__(self, sk: bytes):
        self._s, self._prefix = expand_secret(sk)
        self._pk = ed.encode_point(ed.mul(self._s, B))

    @property
    def public_key(self) -> bytes:
        return self._pk

    def sign(self, msg: bytes) -> bytes:
        """r = H(prefix || M), R = r*B, S = r + H(R || A || M) * s mod L. Retourne R || S."""
        r = sha512_mod_l(self._prefix + msg)
        R_enc = ed.encode_point(ed.mul(r, B))
        k = sha512_mod_l(R_enc + self._pk + msg)
        S = (r + k * self._s) % L
        return R_enc + S.to_bytes(32, "little")


def sign(sk: bytes, msg: bytes) -> bytes:
    """Signature a partir de la cle secrete seule (recalcule A)."""
    return SigningKey(sk).sign(msg)


def verify(pk: bytes, msg: bytes, sig: bytes, cofactored: bool = True) -> bool:
    """Verifie [8]S*B = [8]R + [8]k*A, et refuse S >= L."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    try:
        A = ed.decode_point(pk)
        R = ed.decode_point(sig[:32])
    except ValueError:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    k = sha512_mod_l(sig[:32] + pk + msg)
    left = ed.mul(S, B)
    right = ed.add(R, ed.mul(k, A))
    if cofactored:
        return ed.mul(COFACTOR, left) == ed.mul(COFACTOR, right)
    return left == right
