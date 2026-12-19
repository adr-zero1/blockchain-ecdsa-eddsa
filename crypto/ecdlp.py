"""
Attaques sur le logarithme discret (ECDLP) : trouver d tel que Q = d*G.

Algorithmes : force brute O(n), Baby-Step Giant-Step O(racine(n)) en temps et en memoire,
rho de Pollard O(racine(n)) en temps et O(1) en memoire, Pohlig-Hellman si n n'est pas premier.
Testes sur de petites courbes (16 a 36 bits), puis extrapoles a 256 bits.
"""

import math
import random

from .field import inv_mod
from .weierstrass import WeierstrassCurve


def _small(bits, p, a, b, G, n, h=1):
    return WeierstrassCurve(f"petite-{bits}", p, a, b, G, n, h)


# Petites courbes y^2 = x^3 + a*x + b d'ordre premier n (cofacteur 1)
SMALL_CURVES = {
    16: _small(16, 0x84ef, 0x2c44, 0xb11, (0x2b88, 0x62f1), 0x856d),
    20: _small(20, 0xe5b67, 0x64e0e, 0x411e2, (0xeef, 0xce310), 0xe5fbd),
    24: _small(24, 0xfecc3b, 0x5c0187, 0x968610, (0xfcd164, 0xd9d55b), 0xfeb6e1),
    28: _small(28, 0xe18caa7, 0x573c529, 0x67780d1, (0xabd5e2b, 0xd396e61), 0xe190ad5),
    32: _small(32, 0xfd71bdbf, 0x5d1f5d46, 0x78ecc103, (0x914f374d, 0x6869ef16), 0xfd71b1d1),
    36: _small(36, 0xaa56e3d7b, 0x512ae74b3, 0x37b1ca584, (0x2c718046, 0x1ea5f885d), 0xaa569156f),
}

# Courbe de 32 bits dont l'ordre n'est PAS premier : n = 7*13*29*41*47*89, cofacteur 8
SMOOTH_CURVE = WeierstrassCurve(
    "lisse-32", 0xd7d0a45f, 0x3d5f19fd, 0x406258cc,
    (0xbc9db37c, 0x52bf2025), 0x1afa12c1, 8)


def factor(n: int) -> dict[int, int]:
    """Decomposition en facteurs premiers par divisions successives : {premier: exposant}."""
    f, q = {}, 2
    while q * q <= n:
        while n % q == 0:
            f[q] = f.get(q, 0) + 1
            n //= q
        q += 1
    if n > 1:
        f[n] = f.get(n, 0) + 1
    return f


def brute_force(curve: WeierstrassCurve, G, Q, n: int):
    """Teste d = 1, 2, 3... (R = d*G par additions successives). Retourne (d, operations)."""
    R = None
    for d in range(1, n + 1):
        R = curve.add(R, G)
        if R == Q:
            return d, d
    return None, n


def bsgs(curve: WeierstrassCurve, G, Q, n: int):
    """
    Baby-Step Giant-Step : on ecrit d = i*m + j avec m = racine(n).
    Pas de bebe : on stocke j*G pour j = 0..m-1.
    Pas de geant : on cherche Q - i*(m*G) dans la table.
    Retourne (d, operations, taille de la table).
    """
    m = math.isqrt(n - 1) + 1
    table = {}
    R = None
    for j in range(m):
        table.setdefault(R, j)
        R = curve.add(R, G)
    minus_mG = curve.neg(curve.mul(m, G))
    S = Q
    for i in range(m + 1):
        if S in table:
            return (i * m + table[S]) % n, m + i, len(table)
        S = curve.add(S, minus_mG)
    return None, 2 * m, len(table)


def pollard_rho(curve: WeierstrassCurve, G, Q, n: int, rng=None, max_restarts: int = 20):
    """
    Rho de Pollard (marche pseudo-aleatoire en 3 parties, detection de cycle de Floyd).

    On suit X = a*G + b*Q. Selon x(X) mod 3 :
        0 : X <- X + Q   (b + 1)
        1 : X <- 2X      (2a, 2b)
        2 : X <- X + G   (a + 1)
    La tortue avance d'un pas, le lievre de deux. Quand ils se rencontrent :
        a1*G + b1*Q = a2*G + b2*Q   =>   d = (a2 - a1) / (b1 - b2) mod n
    Retourne (d, iterations).
    """
    rng = rng or random.Random()

    def step(X, a, b):
        part = 0 if X is None else X[0] % 3
        if part == 0:
            return curve.add(X, Q), a, (b + 1) % n
        if part == 1:
            return curve.double(X), (2 * a) % n, (2 * b) % n
        return curve.add(X, G), (a + 1) % n, b

    total = 0
    for _ in range(max_restarts):
        a0, b0 = rng.randrange(n), rng.randrange(n)
        X0 = curve.add(curve.mul(a0, G), curve.mul(b0, Q))
        X1, a1, b1 = X0, a0, b0          # tortue
        X2, a2, b2 = X0, a0, b0          # lievre
        while True:
            X1, a1, b1 = step(X1, a1, b1)
            X2, a2, b2 = step(*step(X2, a2, b2))
            total += 1
            if X1 == X2:
                break
        if (b1 - b2) % n == 0:
            continue                     # collision inutile : on recommence ailleurs
        d = (a2 - a1) * inv_mod(b1 - b2, n) % n
        if curve.mul(d, G) == Q:
            return d, total
    return None, total


def crt(residues: list[int], moduli: list[int]) -> int:
    """Theoreme des restes chinois : x = r_i mod m_i (m_i premiers entre eux)."""
    x, M = 0, 1
    for m in moduli:
        M *= m
    for r, m in zip(residues, moduli):
        Mi = M // m
        x += r * Mi * inv_mod(Mi, m)
    return x % M


def pohlig_hellman(curve: WeierstrassCurve, G, Q, n: int):
    """
    Pohlig-Hellman : si n = q1^e1 * q2^e2 * ..., on resout un petit ECDLP dans chaque
    sous-groupe d'ordre qi^ei (par BSGS), puis on recolle avec les restes chinois.
    Cout ~ somme des racine(qi) au lieu de racine(n).
    Retourne (d, operations, liste des sous-problemes).
    """
    residues, moduli, ops, parts = [], [], 0, []
    for q, e in factor(n).items():
        qe = q ** e
        cof = n // qe
        Gi, Qi = curve.mul(cof, G), curve.mul(cof, Q)        # point d'ordre q^e
        gamma = curve.mul(q ** (e - 1), Gi)                   # point d'ordre q
        di = 0
        for k in range(e):
            # chiffre k de di en base q
            h = curve.mul(q ** (e - 1 - k), curve.add(Qi, curve.neg(curve.mul(di, Gi))))
            dk, o, _ = bsgs(curve, gamma, h, q)
            ops += o
            di += dk * q ** k
        residues.append(di)
        moduli.append(qe)
        parts.append((q, e, di))
    return crt(residues, moduli), ops, parts


def rho_expected_iterations(n: int) -> float:
    """Nombre moyen d'iterations attendu : racine(pi * n / 2)."""
    return math.sqrt(math.pi * n / 2)
