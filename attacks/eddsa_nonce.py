"""
EdDSA et les defauts de nonce : r = H(prefix || M) est deterministe, donc jamais reutilise.

Une implementation non conforme qui reutiliserait r serait cassee :
s = (S1 - S2) / (k1 - k2) mod L.
Lancer : python attacks/eddsa_nonce.py
"""

import secrets

try:
    from ._util import Printer, hx
except ImportError:
    from _util import Printer, hx

from crypto import eddsa
from crypto import edwards as ed
from crypto import reference as ref
from crypto.edwards import B, L
from crypto.field import inv_mod


def recover_scalar_from_reused_r(pk: bytes, m1: bytes, sig1: bytes, m2: bytes, sig2: bytes):
    """Retourne s mod L si les deux signatures ont le meme R, sinon None."""
    if sig1[:32] != sig2[:32]:
        return None
    R_enc = sig1[:32]
    S1 = int.from_bytes(sig1[32:], "little")
    S2 = int.from_bytes(sig2[32:], "little")
    k1 = eddsa.sha512_mod_l(R_enc + pk + m1)
    k2 = eddsa.sha512_mod_l(R_enc + pk + m2)
    if k1 == k2:
        return None
    return (S1 - S2) * inv_mod(k1 - k2, L) % L


def sign_with_scalar(s: int, pk: bytes, msg: bytes, r: int) -> bytes:
    """Signature Ed25519 avec un scalaire s et un nonce r choisis."""
    R_enc = ed.encode_point(ed.mul(r, B))
    k = eddsa.sha512_mod_l(R_enc + pk + msg)
    return R_enc + ((r + k * s) % L).to_bytes(32, "little")


def run(verbose: bool = True) -> dict:
    out = Printer(verbose)
    result = {}

    out.title("EdDSA - la meme erreur de nonce est impossible")
    sk, pk = eddsa.generate_keypair()
    msgs = [b"Bob paie 10 a Carol", b"Bob paie 15 a Carol", b"Bob paie 20 a Dave"]

    out.section("Partie 1 : Bob signe 3 messages differents avec Ed25519 (RFC 8032)")
    sigs = [eddsa.sign(sk, m, pk) for m in msgs]
    for m, sg in zip(msgs, sigs):
        out.say(f"R = {sg[:32].hex()[:16]}...   ({m.decode()})")
    result["distinct_R"] = len({sg[:32] for sg in sigs}) == len(sigs)
    out.ok("tous les R sont differents : r = H(prefix || M) change avec le message")

    result["same_msg_same_sig"] = eddsa.sign(sk, msgs[0], pk) == sigs[0]
    out.ok("le meme message donne la meme signature : rien de nouveau n'est revele")
    rec = recover_scalar_from_reused_r(pk, msgs[0], sigs[0], msgs[1], sigs[1])
    result["attack_fails_on_rfc"] = rec is None
    out.ok("l'attaque \"meme R\" ne trouve aucune paire exploitable")

    out.section("Partie 2 : implementation NON conforme qui reutilise r")
    s, _ = eddsa.expand_secret(sk)
    r_fixed = secrets.randbelow(L)
    bad1 = sign_with_scalar(s, pk, msgs[0], r_fixed)
    bad2 = sign_with_scalar(s, pk, msgs[1], r_fixed)
    out.say(f"R1 = {bad1[:32].hex()[:16]}...   R2 = {bad2[:32].hex()[:16]}...  (identiques)")
    s_rec = recover_scalar_from_reused_r(pk, msgs[0], bad1, msgs[1], bad2)
    # s (clampe) est plus grand que L : on retrouve s mod L, ce qui suffit pour signer
    result["broken_impl_recovered"] = s_rec == s % L
    out.bad(f"s = (S1 - S2)/(k1 - k2) mod L = {hx(s_rec)}  -> scalaire secret retrouve")

    forged_msg = b"Bob paie 1000 a Eve"
    forged = sign_with_scalar(s_rec, pk, forged_msg, secrets.randbelow(L))
    lib_ok = ref.eddsa_verify(ref.eddsa_public_from_bytes(pk), forged_msg, forged)
    result["forgery_valid"] = lib_ok and eddsa.verify(pk, forged_msg, forged)
    out.bad(f"signature forgee de \"{forged_msg.decode()}\" acceptee par OpenSSL : {lib_ok}")

    out.section("Conclusion")
    out.say("Les equations d'EdDSA sont aussi fragiles que celles d'ECDSA si r est repete.")
    out.say("C'est le nonce deterministe r = H(prefix || M), impose par la norme,")
    out.say("qui supprime cette erreur.")
    return result


if __name__ == "__main__":
    run()
