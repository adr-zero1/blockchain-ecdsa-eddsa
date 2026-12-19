"""
Rejeu de transaction : la meme transaction signee renvoyee plusieurs fois.
Protection : nonce de compte.

Lancer : python attacks/replay.py
"""

try:
    from ._util import Printer
except ImportError:
    from _util import Printer

from chain import Blockchain, ValidationError, Wallet
from chain.transaction import ECDSA, EDDSA


def _scenario(check_nonces: bool, out: Printer, replays: int, difficulty: int) -> dict:
    bc = Blockchain(difficulty=difficulty, check_nonces=check_nonces)
    alice, bob = Wallet(ECDSA, "Alice"), Wallet(EDDSA, "Bob")
    bc.mine_pending(alice.address)
    out.say(f"Solde initial d'Alice : {bc.balance(alice.address)}")

    tx = alice.create_transaction(bob.address, 10, bc.next_nonce(alice.address))
    bc.add_transaction(tx)
    bc.mine_pending(bob.address)
    out.say(f"Alice paie 10 a Bob (une seule fois). Solde d'Alice : {bc.balance(alice.address)}")

    accepted = 0
    for i in range(1, replays + 1):
        try:
            bc.add_transaction(tx)              # Bob renvoie la meme transaction
            bc.mine_pending(bob.address)
            accepted += 1
            out.bad(f"rejeu n.{i} ACCEPTE - solde d'Alice : {bc.balance(alice.address)}")
        except ValidationError as e:
            out.ok(f"rejeu n.{i} REFUSE : {e}")
    ok, msg = bc.validate_chain()
    out.say(f"Validation de la chaine : {msg}")
    return {"accepted": accepted, "alice_balance": bc.balance(alice.address), "chain_valid": ok}


def run(verbose: bool = True, replays: int = 2, difficulty: int = 3) -> dict:
    out = Printer(verbose)
    out.title("ATTAQUE 3 - Rejeu de transaction")
    out.section("Chaine SANS nonce de compte (vulnerable)")
    vuln = _scenario(False, out, replays, difficulty)
    out.section("Chaine AVEC nonce de compte")
    prot = _scenario(True, out, replays, difficulty)
    return {"vulnerable": vuln, "protected": prot}


if __name__ == "__main__":
    run()
