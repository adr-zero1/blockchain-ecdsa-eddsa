"""Tests d'Ed25519 et d'EdDSA (vecteurs RFC 8032, section 7.1, TEST 1 a 3)."""

import pytest

from crypto import eddsa
from crypto import edwards as ed
from crypto.edwards import B, L, NEUTRAL, P

RFC8032_VECTORS = [
    # (nom, cle secrete, cle publique, message, signature) - en hexadecimal
    ("TEST 1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("TEST 2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("TEST 3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


# ---------------------------------------------------------------------------
# Courbe d'Edwards
# ---------------------------------------------------------------------------

def test_base_point():
    assert ed.is_on_curve(B)
    assert B[1] == (4 * pow(5, -1, P)) % P          # y = 4/5
    assert B[0] % 2 == 0                            # x " positif " (pair)
    assert ed.mul(L, B) == NEUTRAL                  # L*B = O


def test_unified_addition_law():
    P1, P2, P3 = ed.mul(3, B), ed.mul(5, B), ed.mul(7, B)
    assert ed.add(P1, P2) == ed.add(P2, P1)
    assert ed.add(ed.add(P1, P2), P3) == ed.add(P1, ed.add(P2, P3))
    assert ed.add(P1, NEUTRAL) == P1                # le neutre (0, 1) est un point normal
    assert ed.add(P1, ed.neg(P1)) == NEUTRAL        # aucun cas particulier a traiter
    assert ed.add(P1, P1) == ed.double(P1) == ed.mul(6, B)
    assert ed.add(NEUTRAL, NEUTRAL) == NEUTRAL


def test_ladder_matches_double_and_add():
    for k in (1, 2, 8, 0xDEADBEEF, L - 1, 2**254 + 99):
        assert ed.mul_ladder(k, B) == ed.mul(k, B)


def test_point_encoding_roundtrip():
    for k in (1, 2, 3, 12345, L - 1):
        Pt = ed.mul(k, B)
        enc = ed.encode_point(Pt)
        assert len(enc) == 32
        assert ed.decode_point(enc) == Pt


def test_decode_rejects_invalid():
    with pytest.raises(ValueError):
        ed.decode_point(b"\x00" * 31)               # mauvaise taille
    # y = 2 : x² = 3 / (4d + 1) n'est pas un carre -> pas de point
    bad = (2).to_bytes(32, "little")
    with pytest.raises(ValueError):
        ed.decode_point(bad)


def test_small_order_subgroup():
    """
    Le cofacteur 8 implique l'existence de points d'ordre 1, 2, 4, 8.
    Exemple : (0, -1) est d'ordre 2. Multiplier par 8 l'envoie sur le neutre.
    """
    T2 = (0, P - 1)
    assert ed.is_on_curve(T2)
    assert ed.add(T2, T2) == NEUTRAL
    assert ed.mul(8, ed.add(B, T2)) == ed.mul(8, B)


# ---------------------------------------------------------------------------
# EdDSA - vecteurs RFC 8032 section 7.1
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,sk,pk,msg,sig", RFC8032_VECTORS,
                         ids=[v[0] for v in RFC8032_VECTORS])
def test_rfc8032_vectors(name, sk, pk, msg, sig):
    sk, pk, msg, sig = map(bytes.fromhex, (sk, pk, msg, sig))
    assert eddsa.public_key(sk) == pk
    assert eddsa.sign(sk, msg) == sig
    assert eddsa.verify(pk, msg, sig)
    assert eddsa.verify(pk, msg, sig, cofactored=False)


def test_clamping():
    s = eddsa.clamp(b"\xff" * 32)
    assert s % 8 == 0                    # multiple du cofacteur
    assert s >> 254 == 1                 # bit 254 = 1, bit 255 = 0
    s = eddsa.clamp(b"\x00" * 32)
    assert s == 1 << 254


def test_sign_verify_and_rejections():
    sk, pk = eddsa.generate_keypair()
    msg = b"transaction de test"
    sig = eddsa.sign(sk, msg)
    assert len(sig) == 64 and len(pk) == 32
    assert eddsa.verify(pk, msg, sig)
    assert not eddsa.verify(pk, b"transaction modifiee", sig)
    tampered = sig[:40] + bytes([sig[40] ^ 1]) + sig[41:]
    assert not eddsa.verify(pk, msg, tampered)
    _, pk2 = eddsa.generate_keypair()
    assert not eddsa.verify(pk2, msg, sig)


def test_deterministic_nonce():
    sk, _ = eddsa.generate_keypair()
    s1, s2 = eddsa.sign(sk, b"m1"), eddsa.sign(sk, b"m2")
    assert eddsa.sign(sk, b"m1") == s1             # meme message -> meme signature
    assert s1[:32] != s2[:32]                      # messages differents -> R (donc r) differents


def test_malleability_s_plus_l_rejected():
    """(R, S + L) verifierait la meme equation : la RFC impose S < L pour l'interdire."""
    sk, pk = eddsa.generate_keypair()
    sig = eddsa.sign(sk, b"m")
    S = int.from_bytes(sig[32:], "little")
    mauled = sig[:32] + (S + L).to_bytes(32, "little")
    assert not eddsa.verify(pk, b"m", mauled)
