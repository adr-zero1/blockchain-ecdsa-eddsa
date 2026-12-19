"""Arbre de Merkle SHA-256 : feuille = H(0x00 || txid), noeud = H(0x01 || gauche || droite)."""

import hashlib

EMPTY_ROOT = hashlib.sha256(b"").digest()


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_leaf(txid: bytes) -> bytes:
    return _h(b"\x00" + txid)


def hash_node(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def merkle_root(txids: list[bytes]) -> bytes:
    """Racine de Merkle. Un noeud seul est remonte tel quel (pas duplique)."""
    if not txids:
        return EMPTY_ROOT
    level = [hash_leaf(t) for t in txids]
    while len(level) > 1:
        nxt = [hash_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def merkle_proof(txids: list[bytes], index: int) -> list[tuple[bytes, str]]:
    """Preuve d'inclusion : liste de (hash frere, "L" ou "R")."""
    if not 0 <= index < len(txids):
        raise IndexError("index hors de la liste")
    proof = []
    level = [hash_leaf(t) for t in txids]
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append((level[sibling], "L" if sibling < index else "R"))
        nxt = [hash_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
        index //= 2
    return proof


def verify_proof(txid: bytes, proof: list[tuple[bytes, str]], root: bytes) -> bool:
    """Recalcule la racine a partir de la feuille et de la preuve."""
    h = hash_leaf(txid)
    for sibling, side in proof:
        h = hash_node(sibling, h) if side == "L" else hash_node(h, sibling)
    return h == root
