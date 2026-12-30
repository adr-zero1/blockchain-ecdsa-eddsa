# Blockchain avec transactions signées ECDSA et EdDSA

.

Une blockchain minimale en Python dont les transactions peuvent être signées soit en
**ECDSA sur secp256k1** (Bitcoin, Ethereum), soit en **EdDSA sur Ed25519** (Solana,
Cardano, Stellar), dans le même réseau et le même bloc.

Toute la cryptographie est **implémentée from scratch** : corps fini, courbes, ECDSA
avec RFC 6979, Ed25519 avec RFC 8032. Elle n'utilise que `hashlib`, `hmac` et `secrets`.
Elle est validée sur les vecteurs officiels des RFC, puis comparée à la bibliothèque de
référence `cryptography` (OpenSSL).

---

## Installation

Il faut Python 3.10 ou plus récent.

```bash
git clone https://github.com/adr-zero1/blockchain-ecdsa-eddsa.git && cd blockchain-ecdsa-eddsa
python3 -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

| Commande | Ce que ça fait |
|---|---|
| `python main.py` | Menu principal : choisir ce qu'on veut lancer |
| `pytest -v` | Les 63 tests : RFC 6979 (ECDSA), RFC 8032 (EdDSA) et blockchain |
| `python attacks/nonce_reuse.py` | Récupération de la clé ECDSA (nonce réutilisé ou biaisé) puis vol des fonds |
| `python attacks/eddsa_nonce.py` | Pourquoi EdDSA résiste aux défauts de nonce |
| `python attacks/malleability.py` | Malléabilité (r, s) → (r, n − s) et règle low-s |
| `python attacks/replay.py` | Rejeu de transaction et nonce de compte |
| `python attacks/ecdlp.py` | Logarithme discret : force brute, Baby-Step Giant-Step, rho de Pollard, Pohlig-Hellman |
| `python bench/benchmark.py` | Benchmarks (environ 30 s, `--rapide` pour environ 10 s), export dans `bench/results.csv` |

### Exemple d'utilisation en Python

```python
from chain import Blockchain, Wallet

bc = Blockchain(difficulty=3)
alice = Wallet("ecdsa", "Alice")      # secp256k1
bob   = Wallet("eddsa", "Bob")        # Ed25519

bc.mine_pending(alice.address)        # Alice reçoit la récompense de 50
tx = alice.create_transaction(bob.address, 10, bc.next_nonce(alice.address))
bc.add_transaction(tx)                # vérifie signature, nonce et solde
bc.mine_pending(bob.address)

print(bc.validate_chain())            # (True, 'chaîne valide (3 blocs)')
print(bc.balance(alice.address), bc.balance(bob.address))   # 40 60
```

---

## Structure

```
crypto/                     couche cryptographique (from scratch)
  field.py                  Fp : inverse (Euclide étendu), racines carrées (p ≡ 3 mod 4, p ≡ 5 mod 8, Tonelli-Shanks)
  weierstrass.py            y² = x³ + ax + b : addition, doublement, double-and-add, échelle de Montgomery ; secp256k1, P-256
  ecdsa.py                  ECDSA : clés, nonce RFC 6979, signature, low-s, vérification, encodages SEC 1
  edwards.py                Ed25519 : loi d'addition complète, encodage des points sur 32 octets
  eddsa.py                  Ed25519 RFC 8032 : clamping, signature, vérification (avec cofacteur)
  ecdlp.py                  attaques ECDLP : force brute, BSGS, rho de Pollard, Pohlig-Hellman (petites courbes)
  reference.py              adaptateurs vers `cryptography` (comparaison uniquement)
chain/                      blockchain
  transaction.py            transaction signée, champ « scheme », txid
  wallet.py                 portefeuille ECDSA ou EdDSA
  merkle.py                 arbre de Merkle (séparation de domaine, preuves d'inclusion)
  block.py                  en-tête, hash, preuve de travail
  blockchain.py             état des comptes, mempool, règles de consensus, validation complète
attacks/                    démonstrations exécutables
bench/benchmark.py          évaluation expérimentale
tests/                      tests unitaires RFC 6979, RFC 8032 et blockchain
main.py                     menu principal
```

## Choix de conception

- **Modèle à comptes** (comme Ethereum) : l'adresse est la clé publique en hexadécimal
  (33 octets en ECDSA compressé, 32 octets en EdDSA). Chaque compte a un solde et un
  **nonce de compte** qui empêche le rejeu.
- **Signature d'une transaction** : sur le JSON canonique (clés triées) de tous les
  champs sauf la signature. Le champ `scheme` est signé, donc on ne peut pas le modifier.
- **txid** : SHA-256 de la transaction complète, signature incluse, comme Bitcoin avant
  SegWit. C'est ce qui rend la malléabilité visible. La clé et la signature ne sont
  acceptées que dans une seule écriture hexadécimale (minuscules, sans espace), sinon un
  tiers pourrait changer le txid sans toucher à la signature.
- **Mempool** : revérifié après chaque bloc. Une transaction dont le nonce est périmé ou
  le solde insuffisant est retirée.
- **Consensus** : chaînage par hash, preuve de travail, racine de Merkle, une seule
  coinbase, signatures valides, **low-s obligatoire** pour ECDSA, **S < L** pour EdDSA,
  nonces de compte, soldes.
- **Merkle** : préfixes 0x00 pour les feuilles et 0x01 pour les nœuds (RFC 6962). Un nœud
  isolé remonte tel quel au lieu d'être dupliqué, ce qui évite la faille CVE-2012-2459.
- **Coordonnées affines** : elles sont fidèles aux formules du cours, mais coûtent une
  inversion par opération. Les bibliothèques utilisent des coordonnées projectives.

## Validation

- **RFC 6979** : les 10 vecteurs de l'annexe A.2.5 (P-256, de SHA-1 à SHA-512) donnent
  k, r et s identiques. Le code est générique, donc la même implémentation sert pour
  secp256k1. On y ajoute 5 vecteurs secp256k1 de référence.
- **RFC 8032** : les vecteurs TEST 1, 2 et 3 de la §7.1 donnent une clé publique et une
  signature identiques octet par octet.
- **Interopérabilité avec OpenSSL** :
  - ECDSA : vérification croisée dans les deux sens, et signature déterministe identique
    à celle d'OpenSSL.
  - Ed25519 : signatures identiques octet par octet.

## Résultats (MacBook, Python 3.14, OpenSSL 4.1)

| Schéma | Implémentation | Génération (ms) | Signature (ms) | Vérification (ms) |
|---|---|---:|---:|---:|
| ECDSA | from scratch | 11,6 | 11,8 | 23,4 |
| ECDSA | cryptography | 0,19 | 0,19 | 0,17 |
| EdDSA | from scratch | 13,3 | 13,5 | 27,2 |
| EdDSA | cryptography | 0,026 | 0,025 | 0,074 |

| | Clé privée | Clé publique | Signature |
|---|---:|---:|---:|
| ECDSA secp256k1 | 32 o | 33 o (compressée) | 64 o (r‖s), environ 71 o en DER |
| EdDSA Ed25519 | 32 o | 32 o | 64 o |

Validation d'un bloc de 50 transactions : environ 40 tx/s avec notre code. Avec OpenSSL,
on obtient environ 3 000 tx/s en ECDSA et environ 11 000 tx/s en EdDSA. La vérification
des signatures représente presque tout le coût de validation.

Les chiffres exacts dépendent de la machine : relancer `python bench/benchmark.py`.

## Limites

Ce code est **pédagogique** et ne doit pas servir à protéger de vraies valeurs :
- les entiers Python ne sont pas en temps constant, donc le code est exposé aux canaux
  auxiliaires ;
- il n'y a pas de réseau pair-à-pair, de gestion des forks ni d'ajustement de la
  difficulté ;
- les clés privées sont gardées en mémoire, sans stockage chiffré.
