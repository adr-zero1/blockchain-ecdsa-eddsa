"""
Malleabilite ECDSA : (r, n - s) est aussi valide et change le txid. Contre-mesure : low-s.

Lancer : python attacks/malleability.py
"""

import copy

try:
    from ._util import Printer
except ImportError:
    from _util import Printer

from chain import Blockchain, Transaction, ValidationError, Wallet
from chain.transaction import ECDSA, EDDSA
from crypto import ecdsa, eddsa
from crypto.edwards import L
from crypto.weierstrass import SECP256K1


def maul(tx: Transaction) -> Transaction:
    """Remplace s par n - s (aucun secret necessaire)."""
    r, s = ecdsa.decode_signature(bytes.fromhex(tx.signature))
    t2 = copy.deepcopy(tx)
    t2.signature = ecdsa.encode_signature((r, SECP256K1.n - s)).hex()
    return t2


def _scenario(enforce_low_s: bool, out: Printer, difficulty: int) -> dict:
    bc = Blockchain(difficulty=difficulty, enforce_low_s=enforce_low_s)
    alice, bob, miner = Wallet(ECDSA, "Alice"), Wallet(EDDSA, "Bob"), Wallet(ECDSA, "Mineur")
    bc.mine_pending(alice.address)

    tx = alice.create_transaction(bob.address, 10, bc.next_nonce(alice.address))
    mauled = maul(tx)
    out.say(f"Alice signe un paiement de 10 a Bob : txid = {tx.txid[:16]}...")
    out.say(f"Mallory relaie la version (r, n - s) : txid = {mauled.txid[:16]}...")
    out.say("Meme paiement, txid different.")

    res = {"txid_changed": tx.txid != mauled.txid}
    try:
        bc.add_transaction(mauled)              # la version modifiee arrive en premier
        res["mauled_accepted"] = True
        out.bad("le noeud ACCEPTE la version modifiee")
    except ValidationError as e:
        res["mauled_accepted"] = False
        out.ok(f"le noeud REFUSE la version modifiee : {e}")

    try:
        bc.add_transaction(tx)
        out.say("la transaction originale est acceptee")
    except ValidationError as e:
        out.say(f"la transaction originale est refusee : {e}")
    bc.mine_pending(miner.address)

    found = bc.find_transaction(tx.txid)
    res["original_found"] = found is not None
    if found:
        out.ok(f"Alice retrouve SON txid dans le bloc {found[0]} : paiement confirme")
    else:
        out.bad("Alice ne retrouve pas son txid : elle croit que le paiement a echoue...")
        out.bad(f"...alors que Bob a bien recu les 10 (solde de Bob : {bc.balance(bob.address)})")
    return res


def run(verbose: bool = True, difficulty: int = 3) -> dict:
    out = Printer(verbose)
    out.title("ATTAQUE 2 - Malleabilite de la signature ECDSA")

    d, Q = ecdsa.generate_keypair()
    r, s = ecdsa.sign(d, b"m")
    out.section("Verification mathematique")
    v1 = ecdsa.verify(Q, b"m", (r, s))
    v2 = ecdsa.verify(Q, b"m", (r, SECP256K1.n - s))
    out.say(f"verify(r, s)     = {v1}")
    out.say(f"verify(r, n - s) = {v2}   <- 2e signature valide fabriquee sans la cle")

    out.section("Chaine SANS regle low-s (vulnerable)")
    vuln = _scenario(False, out, difficulty)
    out.section("Chaine AVEC regle low-s")
    prot = _scenario(True, out, difficulty)

    out.section("Et EdDSA ?")
    sk, pk = eddsa.generate_keypair()
    sig = eddsa.sign(sk, b"m")
    S = int.from_bytes(sig[32:], "little")
    mauled = sig[:32] + (S + L).to_bytes(32, "little")
    ed_rejected = not eddsa.verify(pk, b"m", mauled)
    out.ok(f"(R, S + L) refusee grace au controle S < L de la RFC 8032 : {ed_rejected}")

    return {"math_valid": v1 and v2, "vulnerable": vuln, "protected": prot,
            "eddsa_rejected": ed_rejected}


if __name__ == "__main__":
    run()
