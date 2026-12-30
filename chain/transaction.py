"""Transactions signees ECDSA ou EdDSA (modele a comptes, adresse = cle publique)."""

import hashlib
import json
import time
from dataclasses import asdict, dataclass

from crypto import ecdsa, eddsa

ECDSA = "ecdsa"
EDDSA = "eddsa"
COINBASE = "coinbase"
SCHEMES = (ECDSA, EDDSA)


def canonical_json(obj) -> bytes:
    """JSON deterministe : cles triees, sans espaces."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def is_canonical_hex(text: str) -> bool:
    """Une seule ecriture acceptee : minuscules, sans espace (sinon le txid serait modifiable)."""
    try:
        return bytes.fromhex(text).hex() == text
    except ValueError:
        return False


def verify_signature(scheme: str, public_key_hex: str, data: bytes,
                     signature_hex: str, enforce_low_s: bool = True) -> bool:
    """Verifie la signature avec l'algorithme indique par scheme."""
    try:
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    if scheme == ECDSA:
        try:
            Q = ecdsa.decode_public_key(pub)
            rs = ecdsa.decode_signature(sig)
        except ValueError:
            return False
        return ecdsa.verify(Q, data, rs, require_low_s=enforce_low_s)
    if scheme == EDDSA:
        return eddsa.verify(pub, data, sig)
    return False


@dataclass
class Transaction:
    scheme: str
    sender: str
    recipient: str
    amount: int
    nonce: int
    timestamp: int
    signature: str = ""

    def payload(self) -> dict:
        """Champs signes : tout sauf la signature."""
        d = asdict(self)
        del d["signature"]
        return d

    def signing_bytes(self) -> bytes:
        """Message signe."""
        return canonical_json(self.payload())

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(**d)

    def serialize(self) -> bytes:
        return canonical_json(self.to_dict())

    @property
    def txid(self) -> str:
        """SHA-256 de la transaction complete, signature incluse."""
        return hashlib.sha256(self.serialize()).hexdigest()

    @property
    def is_coinbase(self) -> bool:
        return self.scheme == COINBASE

    def has_valid_signature(self, enforce_low_s: bool = True) -> bool:
        if self.scheme not in SCHEMES:
            return False
        if not (is_canonical_hex(self.sender) and is_canonical_hex(self.signature)):
            return False
        return verify_signature(self.scheme, self.sender, self.signing_bytes(),
                                self.signature, enforce_low_s)

    @staticmethod
    def coinbase(miner: str, amount: int, height: int) -> "Transaction":
        """Recompense du mineur : pas d'expediteur ni de signature, nonce = hauteur du bloc."""
        return Transaction(COINBASE, "", miner, amount, height, int(time.time()))

    def __str__(self) -> str:
        if self.is_coinbase:
            return f"[coinbase] -> {short(self.recipient)} : {self.amount}"
        return (f"[{self.scheme}] {short(self.sender)} -> {short(self.recipient)} : "
                f"{self.amount} (nonce {self.nonce})")


def short(key_hex: str) -> str:
    """Cle publique abregee pour l'affichage."""
    return key_hex[:8] + "..." if key_hex else "-"
