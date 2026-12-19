"""
Attaque ECDSA : recuperation de la cle privee si le nonce k est reutilise ou trop faible.

Meme k : k = (z1 - z2) / (s1 - s2) mod n, puis d = (s1*k - z1) / r mod n.
Lancer : python attacks/nonce_reuse.py
"""

import hashlib
import secrets

try:
    from ._util import Printer, hx
except ImportError:                     # lance directement
    from _util import Printer, hx

from chain import Blockchain, Wallet
from chain.transaction import ECDSA, Transaction
from crypto import ecdsa
from crypto.field import inv_mod
from crypto.weierstrass import SECP256K1

CURVE = SECP256K1
N = CURVE.n


def recover_key_from_reused_nonce(Q, z1: int, sig1, z2: int, sig2):
    """Retourne d si les deux signatures ont le meme nonce, sinon None."""
    (r1, s1), (r2, s2) = sig1, sig2
    if r1 != r2:
        return None
    r = r1
    # low-s peut avoir change le signe de s2 : on essaie s2 et n - s2
    for s2_signed in (s2, N - s2):
        denom = (s1 - s2_signed) % N
        if denom == 0:
            continue
        k = (z1 - z2) * inv_mod(denom, N) % N
        d = (s1 * k - z1) * inv_mod(r, N) % N
        if d and CURVE.mul(d, CURVE.G) == Q:
            return d
    return None


def recover_key_from_weak_nonce(Q, z: int, sig, max_bits: int):
    """k dans [1, 2^max_bits] : on teste k*G = G, 2G, 3G... jusqu'a trouver x = r."""
    r, s = sig
    R = None
    for k in range(1, 2**max_bits + 1):
        R = CURVE.add(R, CURVE.G)
        if R[0] % N == r:
            for kk in (k, N - k):
                d = (s * kk - z) * inv_mod(r, N) % N
                if CURVE.mul(d, CURVE.G) == Q:
                    return d, k
    return None, None


class BuggyWallet(Wallet):
    """Portefeuille ECDSA avec un nonce fixe (fixed_k) ou faible (weak_bits bits)."""

    def __init__(self, name="Alice", fixed_k=None, weak_bits=None):
        super().__init__(ECDSA, name)
        self.fixed_k = fixed_k
        self.weak_bits = weak_bits

    def sign(self, data: bytes) -> bytes:
        if self.fixed_k is not None:
            k = self.fixed_k
        else:
            k = secrets.randbelow(2**self.weak_bits) + 1
        return ecdsa.encode_signature(ecdsa.sign(self._d, data, k=k))


def _sig_and_z(tx: Transaction):
    """Donnees publiques lues dans la chaine : (r, s) et z."""
    sig = ecdsa.decode_signature(bytes.fromhex(tx.signature))
    z = ecdsa.hash_to_int(tx.signing_bytes(), CURVE, hashlib.sha256)
    return sig, z


def run(verbose: bool = True, weak_bits: int = 16, difficulty: int = 3) -> dict:
    out = Printer(verbose)
    result = {}

    out.title("ATTAQUE 1 - Reutilisation du nonce en ECDSA")
    bc = Blockchain(difficulty=difficulty)
    alice = BuggyWallet("Alice", fixed_k=secrets.randbelow(N - 1) + 1)
    bob = Wallet(ECDSA, "Bob")
    eve = Wallet(ECDSA, "Eve")

    out.section("Alice mine 2 blocs, puis paie Bob deux fois avec un portefeuille bugge")
    bc.mine_pending(alice.address)
    bc.mine_pending(alice.address)
    bc.add_transaction(alice.create_transaction(bob.address, 10, bc.next_nonce(alice.address)))
    bc.add_transaction(alice.create_transaction(bob.address, 15, bc.next_nonce(alice.address)))
    bc.mine_pending(bob.address)
    out.say(f"Solde d'Alice : {bc.balance(alice.address)}")

    out.section("Eve parcourt la chaine publique et repere deux signatures avec le meme r")
    seen = {}
    pair = None
    for block in bc.chain:
        for tx in block.transactions:
            if tx.scheme != ECDSA:
                continue
            sig, z = _sig_and_z(tx)
            key = (tx.sender, sig[0])
            if key in seen:
                pair = (seen[key], (tx, sig, z))
            seen[key] = (tx, sig, z)
    (tx1, sig1, z1), (tx2, sig2, z2) = pair
    out.say(f"tx1 : r = {hx(sig1[0])}  s1 = {hx(sig1[1])}")
    out.say(f"tx2 : r = {hx(sig2[0])}  s2 = {hx(sig2[1])}")
    out.warn("meme r  =>  meme R = k*G  =>  meme nonce k")

    out.section("Eve calcule k = (z1 - z2)/(s1 - s2) puis d = (s1*k - z1)/r")
    Q = ecdsa.decode_public_key(bytes.fromhex(alice.address))
    d = recover_key_from_reused_nonce(Q, z1, sig1, z2, sig2)
    result["reuse_recovered"] = d == alice._d
    if result["reuse_recovered"]:
        out.ok(f"cle privee retrouvee : d = {hx(d)}  (verifie : d*G = Q)")
    else:
        out.bad("echec de la recuperation")

    out.section("Eve signe a la place d'Alice et vide son compte")
    stolen = Wallet.from_private_key(ECDSA, d, "Eve-en-Alice")
    amount = bc.balance(alice.address)
    bc.add_transaction(stolen.create_transaction(eve.address, amount, bc.next_nonce(alice.address)))
    bc.mine_pending(eve.address)
    ok, msg = bc.validate_chain()
    result["theft_accepted"] = ok and bc.balance(alice.address) == 0
    out.say(f"Validation de la chaine : {msg}")
    out.bad(f"Alice : {bc.balance(alice.address)}   Eve : {bc.balance(eve.address)}  "
            f"-> vol accepte par le reseau (signature valide)")

    out.section("Contre-mesure : portefeuille correct (RFC 6979)")
    good = Wallet(ECDSA, "Alice-RFC6979")
    s1, s2 = good.sign(b"paiement 1"), good.sign(b"paiement 2")
    r1, r2 = s1[:32], s2[:32]
    result["rfc6979_distinct_r"] = r1 != r2
    out.ok(f"r1 = {r1.hex()[:16]}...  r2 = {r2.hex()[:16]}...  -> nonces differents, attaque impossible")

    out.title(f"ATTAQUE 1 bis - Nonce biaise : generateur de {weak_bits} bits")
    weak = BuggyWallet("Alice-RNG-faible", weak_bits=weak_bits)
    msg = b"une seule signature suffit"
    sig = ecdsa.decode_signature(weak.sign(msg))
    z = ecdsa.hash_to_int(msg, CURVE, hashlib.sha256)
    Qw = ecdsa.decode_public_key(bytes.fromhex(weak.address))
    out.say(f"Une signature : r = {hx(sig[0])}  s = {hx(sig[1])}")
    out.say(f"Eve teste k*G pour k = 1 ... 2^{weak_bits} = {2**weak_bits}")
    d_w, k_w = recover_key_from_weak_nonce(Qw, z, sig, weak_bits)
    result["weak_recovered"] = d_w == weak._d
    if result["weak_recovered"]:
        out.ok(f"k = {k_w} trouve, cle privee retrouvee : d = {hx(d_w)}")
    else:
        out.bad("echec")
    out.say("Pour un biais de quelques bits, il faut des reseaux euclidiens")
    out.say("(Hidden Number Problem) et plusieurs centaines de signatures.")
    return result


if __name__ == "__main__":
    run()
