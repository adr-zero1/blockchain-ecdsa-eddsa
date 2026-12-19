"""Portefeuille : une paire de cles ECDSA ou EdDSA, et creation de transactions signees."""

import time
from typing import Optional

from crypto import ecdsa, eddsa

from .transaction import ECDSA, EDDSA, Transaction


class Wallet:
    def __init__(self, scheme: str = ECDSA, name: str = ""):
        if scheme not in (ECDSA, EDDSA):
            raise ValueError(f"schema inconnu : {scheme}")
        self.scheme = scheme
        self.name = name or scheme
        if scheme == ECDSA:
            self._d, Q = ecdsa.generate_keypair()
            self._pub = ecdsa.encode_public_key(Q)            # 33 octets
        else:
            self._sk, self._pub = eddsa.generate_keypair()    # 32 + 32 octets

    @classmethod
    def from_private_key(cls, scheme: str, key, name: str = "") -> "Wallet":
        """Portefeuille a partir d'une cle privee connue (int pour ECDSA, 32 octets pour EdDSA)."""
        w = cls.__new__(cls)
        w.scheme, w.name = scheme, name or scheme
        if scheme == ECDSA:
            w._d = key
            w._pub = ecdsa.encode_public_key(ecdsa.public_key(key))
        elif scheme == EDDSA:
            w._sk = key
            w._pub = eddsa.public_key(key)
        else:
            raise ValueError(f"schema inconnu : {scheme}")
        return w

    @property
    def address(self) -> str:
        """Adresse = cle publique en hexadecimal."""
        return self._pub.hex()

    def sign(self, data: bytes) -> bytes:
        """Signature de 64 octets."""
        if self.scheme == ECDSA:
            return ecdsa.encode_signature(ecdsa.sign(self._d, data))
        return eddsa.sign(self._sk, data, self._pub)

    def create_transaction(self, recipient: str, amount: int, nonce: int,
                           timestamp: Optional[int] = None) -> Transaction:
        tx = Transaction(
            scheme=self.scheme,
            sender=self.address,
            recipient=recipient,
            amount=amount,
            nonce=nonce,
            timestamp=int(time.time()) if timestamp is None else timestamp,
        )
        tx.signature = self.sign(tx.signing_bytes()).hex()
        return tx

    def __repr__(self) -> str:
        return f"Wallet({self.name}, {self.scheme}, {self.address[:8]}...)"
