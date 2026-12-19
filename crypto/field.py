"""Arithmetique modulaire dans le corps fini Fp (p premier)."""


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Euclide etendu : retourne (g, u, v) avec a*u + b*v = g = pgcd(a, b)."""
    old_r, r = a, b
    old_u, u = 1, 0
    old_v, v = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_u, u = u, old_u - q * u
        old_v, v = v, old_v - q * v
    return old_r, old_u, old_v


def inv_mod(a: int, p: int) -> int:
    """Inverse de a modulo p (a * u + p * v = 1 donc a * u = 1 mod p)."""
    a %= p
    if a == 0:
        raise ZeroDivisionError("0 n'est pas inversible modulo p")
    g, u, _ = egcd(a, p)
    if g != 1:
        raise ValueError(f"{a} n'est pas inversible modulo {p} (pgcd = {g})")
    return u % p


def legendre(a: int, p: int) -> int:
    """Symbole de Legendre par le critere d'Euler : 1 (carre), -1 (non carre) ou 0."""
    ls = pow(a % p, (p - 1) // 2, p)
    return -1 if ls == p - 1 else ls


def is_square(a: int, p: int) -> bool:
    return legendre(a, p) != -1


def sqrt_mod_3mod4(a: int, p: int) -> int:
    """Racine carree si p = 3 mod 4 (secp256k1, P-256) : r = a^((p+1)/4)."""
    a %= p
    r = pow(a, (p + 1) // 4, p)
    if (r * r) % p != a:
        raise ValueError("pas de racine carree modulo p")
    return r


def sqrt_mod_5mod8(a: int, p: int) -> int:
    """Racine carree si p = 5 mod 8 (Ed25519), methode de la RFC 8032."""
    a %= p
    x = pow(a, (p + 3) // 8, p)
    if (x * x - a) % p == 0:
        return x
    if (x * x + a) % p == 0:
        # x^2 = -a : on multiplie par la racine de -1
        sqrt_m1 = pow(2, (p - 1) // 4, p)
        return (x * sqrt_m1) % p
    raise ValueError("pas de racine carree modulo p")


def tonelli_shanks(a: int, p: int) -> int:
    """Racine carree modulo p pour un p premier quelconque."""
    a %= p
    if a == 0:
        return 0
    if legendre(a, p) != 1:
        raise ValueError("pas de racine carree modulo p")
    # p - 1 = q * 2^s avec q impair
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    # z : un non-residu quadratique
    z = 2
    while legendre(z, p) != -1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, (b * b) % p
        t, r = (t * c) % p, (r * b) % p
    return r


def sqrt_mod(a: int, p: int) -> int:
    """Racine carree modulo p, methode choisie selon p."""
    if p % 4 == 3:
        return sqrt_mod_3mod4(a, p)
    if p % 8 == 5:
        return sqrt_mod_5mod8(a, p)
    return tonelli_shanks(a, p)
