"""Blockchain : etat des comptes, mempool, regles de consensus, minage et validation."""

from dataclasses import dataclass, field

from .block import Block
from .transaction import SCHEMES, Transaction


class ValidationError(Exception):
    """Transaction, bloc ou chaine invalide."""


@dataclass
class State:
    """Solde et prochain nonce attendu de chaque compte."""
    balances: dict[str, int] = field(default_factory=dict)
    nonces: dict[str, int] = field(default_factory=dict)

    def copy(self) -> "State":
        return State(dict(self.balances), dict(self.nonces))

    def balance(self, address: str) -> int:
        return self.balances.get(address, 0)

    def nonce(self, address: str) -> int:
        return self.nonces.get(address, 0)


GENESIS_TIMESTAMP = 1_766_016_000


class Blockchain:
    def __init__(self, difficulty: int = 3, reward: int = 50,
                 enforce_low_s: bool = True, check_nonces: bool = True):
        self.difficulty = difficulty
        self.reward = reward
        self.enforce_low_s = enforce_low_s
        self.check_nonces = check_nonces
        self.chain: list[Block] = [self._make_genesis()]
        self.state = State()
        self.mempool: list[Transaction] = []

    def _make_genesis(self) -> Block:
        g = Block(0, "0" * 64, [], self.difficulty, timestamp=GENESIS_TIMESTAMP)
        g.mine()
        return g

    @property
    def tip(self) -> Block:
        return self.chain[-1]

    def check_transaction(self, tx: Transaction, state: State) -> None:
        """Schema, montant, signature, nonce de compte, solde."""
        if tx.scheme not in SCHEMES:
            raise ValidationError(f"schema de signature inconnu : {tx.scheme!r}")
        if not isinstance(tx.amount, int) or isinstance(tx.amount, bool) or tx.amount <= 0:
            raise ValidationError("montant invalide (entier strictement positif attendu)")
        if not tx.has_valid_signature(self.enforce_low_s):
            raise ValidationError(f"signature {tx.scheme} invalide")
        self.check_account(tx, state)

    def check_account(self, tx: Transaction, state: State) -> None:
        """Regles qui dependent de l'etat : nonce de compte et solde."""
        if self.check_nonces and tx.nonce != state.nonce(tx.sender):
            raise ValidationError(
                f"nonce de compte incorrect : recu {tx.nonce}, attendu {state.nonce(tx.sender)} "
                f"(transaction rejouee ou hors ordre)")
        if state.balance(tx.sender) < tx.amount:
            raise ValidationError(
                f"solde insuffisant : {state.balance(tx.sender)} < {tx.amount}")

    @staticmethod
    def apply_transaction(tx: Transaction, state: State) -> None:
        if not tx.is_coinbase:
            state.balances[tx.sender] = state.balance(tx.sender) - tx.amount
            state.nonces[tx.sender] = state.nonce(tx.sender) + 1
        state.balances[tx.recipient] = state.balance(tx.recipient) + tx.amount

    def pending_state(self) -> State:
        """Etat courant + transactions du mempool."""
        st = self.state.copy()
        for tx in self.mempool:
            self.apply_transaction(tx, st)
        return st

    def add_transaction(self, tx: Transaction) -> str:
        """Verifie la transaction et l'ajoute au mempool. Retourne son txid."""
        if any(t.txid == tx.txid for t in self.mempool):
            raise ValidationError("transaction deja presente dans le mempool")
        self.check_transaction(tx, self.pending_state())
        self.mempool.append(tx)
        return tx.txid

    def check_block(self, block: Block, prev: Block, state: State) -> State:
        """Verifie un bloc et retourne le nouvel etat."""
        if block.index != prev.index + 1:
            raise ValidationError(f"bloc {block.index} : index incorrect")
        if block.previous_hash != prev.hash:
            raise ValidationError(f"bloc {block.index} : previous_hash ne correspond pas "
                                  f"au hash du bloc {prev.index} (chainage rompu)")
        if block.difficulty != self.difficulty:
            raise ValidationError(f"bloc {block.index} : difficulte incorrecte")
        if block.merkle_root != block.compute_merkle_root():
            raise ValidationError(f"bloc {block.index} : racine de Merkle incorrecte "
                                  f"(transactions modifiees)")
        if block.hash != block.compute_hash():
            raise ValidationError(f"bloc {block.index} : hash incorrect (en-tete modifie)")
        if not block.meets_difficulty():
            raise ValidationError(f"bloc {block.index} : preuve de travail invalide")

        txs = block.transactions
        if not txs or not txs[0].is_coinbase:
            raise ValidationError(f"bloc {block.index} : la 1re transaction doit etre la coinbase")
        cb = txs[0]
        if cb.amount != self.reward or cb.nonce != block.index or not cb.recipient:
            raise ValidationError(f"bloc {block.index} : coinbase invalide")
        if any(t.is_coinbase for t in txs[1:]):
            raise ValidationError(f"bloc {block.index} : plusieurs coinbase")
        txids = [t.txid for t in txs]
        if len(set(txids)) != len(txids):
            raise ValidationError(f"bloc {block.index} : transaction en double")

        new_state = state.copy()
        self.apply_transaction(cb, new_state)
        for i, tx in enumerate(txs[1:], start=1):
            try:
                self.check_transaction(tx, new_state)
            except ValidationError as e:
                raise ValidationError(f"bloc {block.index}, transaction {i} : {e}") from None
            self.apply_transaction(tx, new_state)
        return new_state

    def add_block(self, block: Block) -> None:
        """Valide le bloc puis l'ajoute a la chaine."""
        self.state = self.check_block(block, self.tip, self.state)
        self.chain.append(block)
        self._refresh_mempool()

    def _refresh_mempool(self) -> None:
        """Garde les transactions encore applicables (les signatures sont deja verifiees)."""
        included = {t.txid for t in self.tip.transactions}
        st, kept = self.state.copy(), []
        for tx in self.mempool:
            if tx.txid in included:
                continue
            try:
                self.check_account(tx, st)
            except ValidationError:
                continue
            self.apply_transaction(tx, st)
            kept.append(tx)
        self.mempool = kept

    def mine_pending(self, miner_address: str) -> Block:
        """Coinbase + mempool -> bloc mine et ajoute."""
        height = self.tip.index + 1
        txs = [Transaction.coinbase(miner_address, self.reward, height)] + list(self.mempool)
        block = Block(height, self.tip.hash, txs, self.difficulty)
        block.mine()
        self.add_block(block)
        return block

    def validate_chain(self) -> tuple[bool, str]:
        """Rejoue toute la chaine depuis le bloc genese avec un etat vide."""
        genesis = self.chain[0]
        expected = self._make_genesis()
        if genesis.to_dict() != expected.to_dict():
            return False, "bloc genese modifie"
        state = State()
        for prev, block in zip(self.chain, self.chain[1:]):
            try:
                state = self.check_block(block, prev, state)
            except ValidationError as e:
                return False, str(e)
        return True, f"chaine valide ({len(self.chain)} blocs)"

    def balance(self, address: str) -> int:
        return self.state.balance(address)

    def find_transaction(self, txid: str):
        """Retourne (numero de bloc, transaction) ou None."""
        for block in self.chain:
            for tx in block.transactions:
                if tx.txid == txid:
                    return block.index, tx
        return None

    def next_nonce(self, address: str) -> int:
        """Prochain nonce a utiliser (mempool compris)."""
        return self.pending_state().nonce(address)
