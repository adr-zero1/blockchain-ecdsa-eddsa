"""Courbe d'Edwards tordue Ed25519 : -x^2 + y^2 = 1 + d*x^2*y^2, p = 2^255 - 19."""

from .field import inv_mod, sqrt_mod_5mod8

Point = tuple[int, int]

P = 2**255 - 19
A = -1
D = (-121665 * inv_mod(121666, P)) % P
L = 2**252 + 27742317777372353535851937790883648493   # ordre du point de base
COFACTOR = 8

NEUTRAL: Point = (0, 1)

_BY = (4 * inv_mod(5, P)) % P


def _recover_x(y: int, sign: int) -> int:
    """x^2 = (y^2 - 1) / (d*y^2 + 1), on garde la racine de parite sign."""
    if y >= P:
        raise ValueError("y hors du corps")
    x2 = ((y * y - 1) * inv_mod(D * y * y + 1, P)) % P
    if x2 == 0:
        if sign:
            raise ValueError("x = 0 mais bit de signe a 1 : encodage invalide")
        return 0
    x = sqrt_mod_5mod8(x2, P)
    if (x & 1) != sign:
        x = P - x
    return x


# Point de base : y = 4/5, x pair
B: Point = (_recover_x(_BY, 0), _BY)


def is_on_curve(Pt: Point) -> bool:
    x, y = Pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def neg(Pt: Point) -> Point:
    """Oppose : -(x, y) = (-x, y)."""
    x, y = Pt
    return ((-x) % P, y)


def add(P1: Point, P2: Point) -> Point:
    """Addition complete (sans cas particulier), une seule inversion pour les deux denominateurs."""
    x1, y1 = P1
    x2, y2 = P2
    t = (D * x1 * x2 % P) * (y1 * y2) % P
    num_x = (x1 * y2 + x2 * y1) % P
    num_y = (y1 * y2 + x1 * x2) % P
    den_x = (1 + t) % P
    den_y = (1 - t) % P
    inv = inv_mod(den_x * den_y, P)
    x3 = num_x * den_y % P * inv % P
    y3 = num_y * den_x % P * inv % P
    return (x3, y3)


def double(Pt: Point) -> Point:
    """Meme formule que l'addition."""
    return add(Pt, Pt)


def mul(k: int, Pt: Point) -> Point:
    """k*P par double-and-add, en partant du neutre (0, 1)."""
    if k < 0:
        return mul(-k, neg(Pt))
    R = NEUTRAL
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == "1":
            R = add(R, Pt)
    return R


def mul_ladder(k: int, Pt: Point, bits: int = 256) -> Point:
    """k*P par echelle de Montgomery."""
    R0, R1 = NEUTRAL, Pt
    for i in reversed(range(bits)):
        if (k >> i) & 1:
            R0, R1 = add(R0, R1), add(R1, R1)
        else:
            R0, R1 = add(R0, R0), add(R0, R1)
    return R0


def encode_point(Pt: Point) -> bytes:
    """32 octets little-endian : y, et le bit 255 contient la parite de x."""
    x, y = Pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data: bytes) -> Point:
    if len(data) != 32:
        raise ValueError("un point Ed25519 fait 32 octets")
    v = int.from_bytes(data, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    Pt = (x, y)
    if not is_on_curve(Pt):
        raise ValueError("point hors de la courbe")
    return Pt
