"""Bloc : en-tete hache en SHA-256, chainage et preuve de travail."""

import hashlib
import time
from dataclasses import dataclass, field

from .merkle import merkle_root
from .transaction import Transaction, canonical_json


@dataclass
class Block:
    index: int
    previous_hash: str
    transactions: list[Transaction]
    difficulty: int      # nombre de zeros hexadecimaux exiges au debut du hash
    timestamp: int = field(default_factory=lambda: int(time.time()))
    nonce: int = 0
    merkle_root: str = ""
    hash: str = ""

    def __post_init__(self):
        if not self.merkle_root:
            self.merkle_root = self.compute_merkle_root()
        if not self.hash:
            self.hash = self.compute_hash()

    def compute_merkle_root(self) -> str:
        return merkle_root([bytes.fromhex(tx.txid) for tx in self.transactions]).hex()

    def header(self) -> dict:
        return {
            "index": self.index,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.header())).hexdigest()

    def meets_difficulty(self) -> bool:
        return self.hash.startswith("0" * self.difficulty)

    def mine(self) -> int:
        """Essaie nonce = 0, 1, 2... jusqu'a un hash valide. Retourne le nombre d'essais."""
        self.merkle_root = self.compute_merkle_root()
        self.nonce = 0
        target = "0" * self.difficulty
        while True:
            self.hash = self.compute_hash()
            if self.hash.startswith(target):
                return self.nonce + 1
            self.nonce += 1

    def to_dict(self) -> dict:
        d = self.header()
        d["hash"] = self.hash
        d["transactions"] = [tx.to_dict() for tx in self.transactions]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(
            index=d["index"],
            previous_hash=d["previous_hash"],
            transactions=[Transaction.from_dict(t) for t in d["transactions"]],
            difficulty=d["difficulty"],
            timestamp=d["timestamp"],
            nonce=d["nonce"],
            merkle_root=d["merkle_root"],
            hash=d["hash"],
        )
