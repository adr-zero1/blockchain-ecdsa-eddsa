"""
Logarithme discret (ECDLP) : force brute, Baby-Step Giant-Step, rho de Pollard, Pohlig-Hellman.

Sur de petites courbes (16 a 36 bits), puis extrapolation a secp256k1 (256 bits).
Lancer : python attacks/ecdlp.py
"""

import math
import random
import time

try:
    from ._util import Printer
except ImportError:
    from _util import Printer

from crypto.ecdlp import (SMALL_CURVES, SMOOTH_CURVE, bsgs, brute_force, factor,
                          pohlig_hellman, pollard_rho, rho_expected_iterations)
from crypto.weierstrass import SECP256K1

AGE_UNIVERS_ANS = 1.38e10


def _timed(fn, *args):
    t0 = time.perf_counter()
    res = fn(*args)
    return res, time.perf_counter() - t0


def _table(out: Printer, headers, rows):
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    out.say(" | ".join(str(h).ljust(w) for h, w in zip(headers, widths)))
    out.say("-+-".join("-" * w for w in widths))
    for r in rows:
        out.say(" | ".join(str(c).rjust(w) for c, w in zip(r, widths)))


def run(verbose: bool = True, max_bits: int = 32, brute_max_bits: int = 20, seed=None) -> dict:
    out = Printer(verbose)
    rng = random.Random(seed)
    result = {"found": {}, "rows": []}

    out.title("ATTAQUE 4 - Logarithme discret : retrouver d a partir de Q = d*G")
    out.say("Toute la securite d'ECDSA et d'EdDSA repose sur ce probleme.")
    out.say("On l'attaque sur de petites courbes, puis on extrapole a 256 bits.")

    # Partie 1 : les trois methodes sur une courbe de 20 bits
    c = SMALL_CURVES[20]
    d = rng.randrange(1, c.n)
    Q = c.mul(d, c.G)
    out.section(f"Partie 1 : courbe de 20 bits, n = {c.n} (premier)")
    out.say(f"Cle privee secrete d = {d}")
    out.say(f"Cle publique Q = d*G = ({Q[0]}, {Q[1]})")
    out.say("On cherche d en ne connaissant que G, Q et n :")

    (d1, ops1), t1 = _timed(brute_force, c, c.G, Q, c.n)
    out.say(f"  force brute     : d = {d1}   {ops1:>9} additions      {t1:.3f} s")
    (d2, ops2, mem), t2 = _timed(bsgs, c, c.G, Q, c.n)
    out.say(f"  baby-step giant : d = {d2}   {ops2:>9} operations     {t2:.3f} s   (table de {mem} points)")
    (d3, ops3), t3 = _timed(pollard_rho, c, c.G, Q, c.n, rng)
    out.say(f"  rho de Pollard  : d = {d3}   {ops3:>9} iterations     {t3:.3f} s   (memoire constante)")
    ok = d1 == d2 == d3 == d
    result["found"]["part1"] = ok
    out.ok("les trois methodes retrouvent la meme cle d") if ok else out.bad("echec")
    out.say(f"racine(n) = {math.isqrt(c.n)} : BSGS et rho font ~racine(n) operations, la force brute ~n.")

    # Partie 2 : evolution avec la taille de la courbe
    out.section("Partie 2 : quand la courbe grandit de 4 bits, racine(n) est multiplie par 4")
    rows = []
    rho_speed = None
    for bits, c in SMALL_CURVES.items():
        if bits > max_bits:
            break
        d = rng.randrange(1, c.n)
        Q = c.mul(d, c.G)
        if bits <= brute_max_bits:
            (db, opsb), tb = _timed(brute_force, c, c.G, Q, c.n)
            brute_txt = f"{tb:.3f} s"
        else:
            db, brute_txt = d, "trop long"
        (ds, opss, mem), ts = _timed(bsgs, c, c.G, Q, c.n)
        (dr, opsr), tr = _timed(pollard_rho, c, c.G, Q, c.n, rng)
        found = db == d and ds == d and dr == d
        result["found"][bits] = found
        rho_speed = opsr / tr if tr > 0 else rho_speed
        rows.append([bits, math.isqrt(c.n), brute_txt, f"{ts:.3f} s", mem,
                     opsr, int(rho_expected_iterations(c.n)), f"{tr:.3f} s",
                     "oui" if found else "NON"])
    result["rows"] = rows
    _table(out, ["bits", "racine(n)", "force brute", "BSGS", "memoire BSGS",
                 "rho iter.", "rho attendu", "rho", "d trouve"], rows)
    out.say("rho attendu = racine(pi*n/2) : le nombre d'iterations mesure est proche de la theorie.")

    # Partie 3 : extrapolation a secp256k1
    out.section("Partie 3 : et pour secp256k1 (n ~ 2^256) ?")
    iters = rho_expected_iterations(SECP256K1.n)
    out.say(f"Iterations necessaires : racine(pi*n/2) ~ 2^{math.log2(iters):.1f} ~ {iters:.2e}")
    out.say(f"Notre Python fait ~{rho_speed:,.0f} iterations/s sur une petite courbe.")
    years_ours = iters / rho_speed / (3600 * 24 * 365)
    fast = 1e9 * 1e9                     # 1 milliard de machines a 1 milliard d'iterations/s
    years_fast = iters / fast / (3600 * 24 * 365)
    out.say(f"  avec notre code                           : {years_ours:.1e} ans")
    out.say(f"  avec 1 milliard de machines a 10^9 it./s  : {years_fast:.1e} ans")
    out.say(f"  age de l'univers                          : {AGE_UNIVERS_ANS:.1e} ans")
    out.ok("le rho de Pollard est la meilleure attaque connue, et il reste impossible a 256 bits")
    out.say("-> c'est le sens de \"128 bits de securite\" : environ 2^128 operations.")
    result["years_fast"] = years_fast

    # Partie 4 : Pohlig-Hellman, pourquoi n doit etre premier
    out.section("Partie 4 : Pohlig-Hellman - pourquoi l'ordre n doit etre PREMIER")
    c = SMOOTH_CURVE
    d = rng.randrange(1, c.n)
    Q = c.mul(d, c.G)
    fac = " * ".join(f"{q}^{e}" if e > 1 else str(q) for q, e in factor(c.n).items())
    out.say(f"Courbe de 32 bits, mais n = {c.n} = {fac} (et cofacteur {c.h})")
    (dp, opsp, parts), tp = _timed(pohlig_hellman, c, c.G, Q, c.n)
    for q, e, di in parts:
        out.say(f"  sous-groupe d'ordre {q:>3} : d mod {q:<3} = {di}")
    out.say(f"  restes chinois  -> d = {dp}   ({opsp} operations, {tp:.4f} s)")
    prime32 = SMALL_CURVES[32]
    result["pohlig_ok"] = dp == d
    out.ok(f"cle retrouvee en {opsp} operations, contre ~{int(rho_expected_iterations(prime32.n))} "
           f"pour une courbe de 32 bits d'ordre premier")
    out.say("-> secp256k1 a un ordre n premier ; Ed25519 travaille dans un sous-groupe d'ordre")
    out.say("   premier L (cofacteur 8, neutralise par le clamping et la multiplication par 8).")
    return result


if __name__ == "__main__":
    run()
