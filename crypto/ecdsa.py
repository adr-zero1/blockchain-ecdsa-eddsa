"""ECDSA : cles, nonce RFC 6979, signature, low-s, verification, encodages SEC 1."""

import hashlib
import hmac
import secrets
from typing import Callable, Iterator, Optional

from .field import inv_mod, sqrt_mod
from .weierstrass import SECP256K1, Point, WeierstrassCurve

HashFunc = Callable[..., "hashlib._Hash"]
Signature = tuple[int, int]


# Conversions de la RFC 6979 (section 2.3)

def bits2int(b: bytes, qlen: int) -> int:
    """Entier big-endian limite aux qlen bits de poids fort."""
    x = int.from_bytes(b, "big")
    blen = len(b) * 8
    if blen > qlen:
        x >>= blen - qlen
    return x


def int2octets(x: int, qlen: int) -> bytes:
    rlen = (qlen + 7) // 8
    return x.to_bytes(rlen, "big")


def bits2octets(b: bytes, q: int, qlen: int) -> bytes:
    z1 = bits2int(b, qlen)
    z2 = z1 - q if z1 >= q else z1
    return int2octets(z2, qlen)


def hash_to_int(msg: bytes, curve: WeierstrassCurve, hashfunc: HashFunc) -> int:
    """z = H(m) mod n."""
    return bits2int(hashfunc(msg).digest(), curve.n.bit_length()) % curve.n


def rfc6979_nonces(d: int, h1: bytes, curve: WeierstrassCurve,
                   hashfunc: HashFunc = hashlib.sha256) -> Iterator[int]:
    """Candidats k de la RFC 6979 (HMAC-DRBG), k depend de la cle et du message."""
    q = curve.n
    qlen = q.bit_length()
    hlen = hashfunc().digest_size

    def mac(key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, hashfunc).digest()

    x_oct = int2octets(d, qlen)
    h_oct = bits2octets(h1, q, qlen)

    V = b"\x01" * hlen
    K = b"\x00" * hlen
    K = mac(K, V + b"\x00" + x_oct + h_oct)
    V = mac(K, V)
    K = mac(K, V + b"\x01" + x_oct + h_oct)
    V = mac(K, V)

    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = mac(K, V)
            T += V
        k = bits2int(T, qlen)
        if 1 <= k < q:
            yield k
        K = mac(K, V + b"\x00")
        V = mac(K, V)


# Cles

def generate_private_key(curve: WeierstrassCurve = SECP256K1) -> int:
    """d au hasard dans [1, n-1]."""
    return secrets.randbelow(curve.n - 1) + 1


def public_key(d: int, curve: WeierstrassCurve = SECP256K1) -> Point:
    """Q = d*G."""
    if not 1 <= d < curve.n:
        raise ValueError("cle privee hors de [1, n-1]")
    return curve.mul(d, curve.G)


def generate_keypair(curve: WeierstrassCurve = SECP256K1) -> tuple[int, Point]:
    d = generate_private_key(curve)
    return d, public_key(d, curve)


# Signature et verification

def is_low_s(s: int, curve: WeierstrassCurve = SECP256K1) -> bool:
    return s <= curve.n // 2


def normalize_s(sig: Signature, curve: WeierstrassCurve = SECP256K1) -> Signature:
    """Remplace s par n - s si s > n/2."""
    r, s = sig
    return (r, s) if is_low_s(s, curve) else (r, curve.n - s)


def sign(d: int, msg: bytes, curve: WeierstrassCurve = SECP256K1,
         hashfunc: HashFunc = hashlib.sha256, low_s: bool = True,
         k: Optional[int] = None) -> Signature:
    """Signe msg : r = x(k*G), s = k^-1 * (z + r*d) mod n. Le parametre k sert aux attaques."""
    n = curve.n
    z = hash_to_int(msg, curve, hashfunc)
    candidates = iter([k]) if k is not None else rfc6979_nonces(
        d, hashfunc(msg).digest(), curve, hashfunc)

    for kk in candidates:
        R = curve.mul(kk, curve.G)
        r = R[0] % n
        if r == 0:
            continue
        s = (inv_mod(kk, n) * (z + r * d)) % n
        if s == 0:
            continue
        if low_s and s > n // 2:
            s = n - s
        return (r, s)
    raise ValueError("nonce fourni invalide (r = 0 ou s = 0)")


def verify(Q: Point, msg: bytes, sig: Signature,
           curve: WeierstrassCurve = SECP256K1,
           hashfunc: HashFunc = hashlib.sha256,
           require_low_s: bool = False) -> bool:
    """Accepte si x(u1*G + u2*Q) mod n = r, avec u1 = z/s et u2 = r/s."""
    n = curve.n
    try:
        r, s = sig
    except (TypeError, ValueError):
        return False
    if not (1 <= r < n and 1 <= s < n):
        return False
    if require_low_s and not is_low_s(s, curve):
        return False
    if Q is None or not curve.is_on_curve(Q):
        return False

    z = hash_to_int(msg, curve, hashfunc)
    w = inv_mod(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    X = curve.add(curve.mul(u1, curve.G), curve.mul(u2, Q))
    if X is None:
        return False
    return X[0] % n == r


# Encodages : cle publique compressee (33 octets), signature r||s (64 octets)

def encode_public_key(Q: Point, curve: WeierstrassCurve = SECP256K1) -> bytes:
    """0x02 si y pair, 0x03 si y impair, puis x."""
    x, y = Q
    size = (curve.p.bit_length() + 7) // 8
    return bytes([2 + (y & 1)]) + x.to_bytes(size, "big")


def decode_public_key(data: bytes, curve: WeierstrassCurve = SECP256K1) -> Point:
    """Retrouve y a partir de x par une racine carree (accepte aussi 0x04 || x || y)."""
    size = (curve.p.bit_length() + 7) // 8
    p = curve.p
    if len(data) == 1 + 2 * size and data[0] == 4:
        Q = (int.from_bytes(data[1:1 + size], "big"), int.from_bytes(data[1 + size:], "big"))
    elif len(data) == 1 + size and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= p:
            raise ValueError("abscisse hors du corps")
        y = sqrt_mod((x * x * x + curve.a * x + curve.b) % p, p)
        if (y & 1) != (data[0] & 1):
            y = p - y
        Q = (x, y)
    else:
        raise ValueError("encodage de cle publique invalide")
    if not curve.is_on_curve(Q):
        raise ValueError("le point n'est pas sur la courbe")
    return Q


def encode_signature(sig: Signature, curve: WeierstrassCurve = SECP256K1) -> bytes:
    size = (curve.n.bit_length() + 7) // 8
    r, s = sig
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def decode_signature(data: bytes, curve: WeierstrassCurve = SECP256K1) -> Signature:
    size = (curve.n.bit_length() + 7) // 8
    if len(data) != 2 * size:
        raise ValueError("signature ECDSA de taille invalide")
    return int.from_bytes(data[:size], "big"), int.from_bytes(data[size:], "big")
