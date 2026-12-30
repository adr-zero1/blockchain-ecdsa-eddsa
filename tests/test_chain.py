"""Tests de la blockchain : regles de validation, attaques, encodage unique, file d'attente et cles."""

import copy
import inspect

import pytest

from chain import Block, Blockchain, Transaction, ValidationError, Wallet
from crypto import ecdsa, eddsa
from crypto.weierstrass import SECP256K1

SCHEMES = ("ecdsa", "eddsa")


@pytest.fixture
def net():
    """Chaine de difficulte 1 : Alice (ECDSA) et Bob (EdDSA) ont 50 chacun."""
    bc = Blockchain(difficulty=1)
    alice, bob = Wallet("ecdsa", "Alice"), Wallet("eddsa", "Bob")
    bc.mine_pending(alice.address)
    bc.mine_pending(bob.address)
    return bc, alice, bob


def external_block(bc, miner, *txs):
    """Bloc mine par un autre noeud."""
    height = bc.tip.index + 1
    cb = Transaction.coinbase(miner.address, bc.reward, height)
    block = Block(height, bc.tip.hash, [cb, *txs], bc.difficulty)
    block.mine()
    return block


def test_mixed_block(net):
    bc, alice, bob = net
    bc.add_transaction(alice.create_transaction(bob.address, 10, 0))
    bc.add_transaction(bob.create_transaction(alice.address, 5, 0))
    block = bc.mine_pending(alice.address)
    assert [t.scheme for t in block.transactions] == ["coinbase", "ecdsa", "eddsa"]
    assert bc.validate_chain()[0]
    assert (bc.balance(alice.address), bc.balance(bob.address)) == (95, 55)


def test_tampered_amount_is_detected(net):
    """Meme en recalculant tout et en reminant, la signature bloque la modification."""
    bc, alice, bob = net
    bc.add_transaction(alice.create_transaction(bob.address, 10, 0))
    bc.mine_pending(bob.address)
    block = bc.tip
    block.transactions[1].amount = 40
    assert "Merkle" in bc.validate_chain()[1]
    block.mine()
    assert "signature" in bc.validate_chain()[1]


def test_broken_link_is_detected(net):
    bc, alice, bob = net
    bc.chain[1].transactions[0].recipient = bob.address
    bc.chain[1].mine()
    assert "chainage rompu" in bc.validate_chain()[1]


def test_double_spend_and_bad_amount(net):
    bc, alice, bob = net
    bc.add_transaction(alice.create_transaction(bob.address, 40, 0))
    with pytest.raises(ValidationError, match="solde"):
        bc.add_transaction(alice.create_transaction(bob.address, 40, 1))
    with pytest.raises(ValidationError, match="montant"):
        bc.add_transaction(alice.create_transaction(bob.address, -5, 1))


def test_replay_is_rejected(net):
    bc, alice, bob = net
    tx = alice.create_transaction(bob.address, 10, 0)
    bc.add_transaction(tx)
    bc.mine_pending(bob.address)
    with pytest.raises(ValidationError, match="nonce"):
        bc.add_transaction(tx)


def test_high_s_is_rejected(net):
    bc, alice, bob = net
    tx = alice.create_transaction(bob.address, 10, 0)
    r, s = ecdsa.decode_signature(bytes.fromhex(tx.signature))
    tx.signature = ecdsa.encode_signature((r, SECP256K1.n - s)).hex()
    with pytest.raises(ValidationError, match="signature"):
        bc.add_transaction(tx)


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("rewrite", [str.upper, lambda h: " " + h, lambda h: h + "\n"],
                         ids=["majuscules", "espace", "retour-ligne"])
def test_signature_hex_must_be_canonical(scheme, rewrite):
    bc = Blockchain(difficulty=1)
    alice, bob = Wallet(scheme), Wallet("eddsa")
    bc.mine_pending(alice.address)
    tx = alice.create_transaction(bob.address, 10, 0)
    variant = copy.deepcopy(tx)
    variant.signature = rewrite(tx.signature)
    assert variant.txid != tx.txid
    with pytest.raises(ValidationError, match="signature"):
        bc.add_transaction(variant)
    bc.add_transaction(tx)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_sender_hex_must_be_canonical(scheme):
    """Une meme cle ne doit pas donner deux adresses."""
    alice = Wallet(scheme)
    tx = Transaction(scheme, alice.address.upper(), alice.address, 1, 0, 0)
    tx.signature = alice.sign(tx.signing_bytes()).hex()
    assert not tx.has_valid_signature()


def test_stale_transaction_leaves_mempool(net):
    bc, alice, bob = net
    pending = alice.create_transaction(bob.address, 10, 0)
    other = alice.create_transaction(bob.address, 20, 0)
    bc.add_transaction(pending)
    bc.add_block(external_block(bc, bob, other))
    assert bc.mempool == []
    assert bc.next_nonce(alice.address) == 1
    bc.mine_pending(bob.address)
    assert bc.validate_chain()[0]


def test_unfunded_transaction_leaves_mempool(net):
    """Le solde est aussi reverifie, et les transactions encore valides restent."""
    bc, alice, bob = net
    first = alice.create_transaction(bob.address, 10, 0)
    second = alice.create_transaction(bob.address, 40, 1)
    third = bob.create_transaction(alice.address, 5, 0)
    for tx in (first, second, third):
        bc.add_transaction(tx)
    bc.add_block(external_block(bc, bob, alice.create_transaction(bob.address, 30, 0)))
    assert bc.mempool == [third]
    bc.mine_pending(bob.address)
    assert bc.validate_chain()[0]


def test_eddsa_sign_takes_no_public_key():
    assert list(inspect.signature(eddsa.sign).parameters) == ["sk", "msg"]
    sk, _ = eddsa.generate_keypair()
    _, other_pk = eddsa.generate_keypair()
    with pytest.raises(TypeError):
        eddsa.sign(sk, b"m", other_pk)


def test_signing_key_matches_sign():
    sk, pk = eddsa.generate_keypair()
    key = eddsa.SigningKey(sk)
    assert key.public_key == pk
    assert key.sign(b"m") == eddsa.sign(sk, b"m")
    with pytest.raises(AttributeError):
        key.public_key = b"\x00" * 32
