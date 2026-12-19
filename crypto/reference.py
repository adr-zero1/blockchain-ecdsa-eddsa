"""Adaptateurs vers la bibliotheque cryptography (OpenSSL), pour la comparaison uniquement."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

# ECDSA secp256k1

_CURVE = ec.SECP256K1()


def ecdsa_generate_keypair():
    priv = ec.generate_private_key(_CURVE)
    return priv, priv.public_key()


def ecdsa_private_from_int(d: int):
    return ec.derive_private_key(d, _CURVE)


def ecdsa_public_from_point(Q):
    return ec.EllipticCurvePublicNumbers(Q[0], Q[1], _CURVE).public_key()


def ecdsa_public_to_point(pub):
    nums = pub.public_numbers()
    return (nums.x, nums.y)


def ecdsa_sign(priv, msg: bytes, deterministic: bool = False):
    """Retourne (r, s). k aleatoire par defaut, RFC 6979 si deterministic=True, pas de low-s."""
    algo = ec.ECDSA(hashes.SHA256(), deterministic_signing=deterministic)
    der = priv.sign(msg, algo)
    return decode_dss_signature(der)


def ecdsa_verify(pub, msg: bytes, sig) -> bool:
    r, s = sig
    try:
        pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# Ed25519

def eddsa_generate_keypair():
    priv = ed25519.Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def eddsa_private_from_bytes(sk: bytes):
    return ed25519.Ed25519PrivateKey.from_private_bytes(sk)


def eddsa_public_from_bytes(pk: bytes):
    return ed25519.Ed25519PublicKey.from_public_bytes(pk)


def eddsa_public_to_bytes(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def eddsa_sign(priv, msg: bytes) -> bytes:
    return priv.sign(msg)


def eddsa_verify(pub, msg: bytes, sig: bytes) -> bool:
    try:
        pub.verify(sig, msg)
        return True
    except InvalidSignature:
        return False
