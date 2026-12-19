"""
Benchmarks : ECDSA vs EdDSA, notre code vs la bibliotheque cryptography (OpenSSL).

Lancer : python bench/benchmark.py            (environ 30 s)
         python bench/benchmark.py --rapide   (environ 10 s)
Resultats exportes dans bench/results.csv.
"""

import argparse
import csv
import secrets
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import chain.transaction as txmod                                     # noqa: E402
from chain import Blockchain, Wallet                                  # noqa: E402
from chain.transaction import ECDSA, EDDSA                            # noqa: E402
from crypto import ecdsa, eddsa                                       # noqa: E402
from crypto import edwards as ed                                      # noqa: E402
from crypto import reference as ref                                   # noqa: E402
from crypto.weierstrass import SECP256K1                              # noqa: E402

ROWS: list[dict] = []          # lignes du CSV


def record(category, scheme, impl, metric, value, unit):
    ROWS.append({"categorie": category, "schema": scheme, "implementation": impl,
                 "mesure": metric, "valeur": round(value, 4), "unite": unit})


def time_it(fn, iters: int) -> float:
    """Temps moyen d'un appel en millisecondes."""
    fn(0)
    t0 = time.perf_counter()
    for i in range(iters):
        fn(i)
    return (time.perf_counter() - t0) / iters * 1000


def table(title: str, headers: list[str], rows: list[list]) -> None:
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    line = "+".join("-" * (w + 2) for w in widths)
    print(f"\n{title}\n+{line}+")
    print("| " + " | ".join(str(h).ljust(w) for h, w in zip(headers, widths)) + " |")
    print(f"+{line}+")
    for r in rows:
        print("| " + " | ".join(str(c).rjust(w) for c, w in zip(r, widths)) + " |")
    print(f"+{line}+")


# 1. Temps des primitives

def bench_primitives(it_ours: int, it_lib: int) -> None:
    msgs = [b"transaction %d" % i for i in range(max(it_ours, it_lib) + 1)]
    results = {}

    d, Q = ecdsa.generate_keypair()
    sig = ecdsa.sign(d, msgs[0])
    results[("ECDSA", "from scratch")] = (
        time_it(lambda i: ecdsa.generate_keypair(), it_ours),
        time_it(lambda i: ecdsa.sign(d, msgs[i]), it_ours),
        time_it(lambda i: ecdsa.verify(Q, msgs[0], sig), it_ours),
    )
    priv, pub = ref.ecdsa_generate_keypair()
    lsig = ref.ecdsa_sign(priv, msgs[0])
    results[("ECDSA", "cryptography")] = (
        time_it(lambda i: ref.ecdsa_generate_keypair(), it_lib),
        time_it(lambda i: ref.ecdsa_sign(priv, msgs[i]), it_lib),
        time_it(lambda i: ref.ecdsa_verify(pub, msgs[0], lsig), it_lib),
    )
    sk, pk = eddsa.generate_keypair()
    esig = eddsa.sign(sk, msgs[0], pk)
    results[("EdDSA", "from scratch")] = (
        time_it(lambda i: eddsa.generate_keypair(), it_ours),
        time_it(lambda i: eddsa.sign(sk, msgs[i], pk), it_ours),
        time_it(lambda i: eddsa.verify(pk, msgs[0], esig), it_ours),
    )
    epriv, epub = ref.eddsa_generate_keypair()
    lesig = ref.eddsa_sign(epriv, msgs[0])
    results[("EdDSA", "cryptography")] = (
        time_it(lambda i: ref.eddsa_generate_keypair(), it_lib),
        time_it(lambda i: ref.eddsa_sign(epriv, msgs[i]), it_lib),
        time_it(lambda i: ref.eddsa_verify(epub, msgs[0], lesig), it_lib),
    )

    rows = []
    for (scheme, impl), (kg, sg, vf) in results.items():
        rows.append([scheme, impl, f"{kg:.3f}", f"{sg:.3f}", f"{vf:.3f}"])
        for name, v in (("generation_cles", kg), ("signature", sg), ("verification", vf)):
            record("temps", scheme, impl, name, v, "ms")
    table("1. Temps moyens (ms par operation)",
          ["Schema", "Implementation", "Generation", "Signature", "Verification"], rows)

    rows = []
    for scheme in ("ECDSA", "EdDSA"):
        ours = results[(scheme, "from scratch")]
        lib = results[(scheme, "cryptography")]
        ratios = [o / l for o, l in zip(ours, lib)]
        rows.append([scheme] + [f"x{r:,.0f}" for r in ratios])
    table("   Notre code est plus lent qu'OpenSSL d'un facteur :",
          ["Schema", "Generation", "Signature", "Verification"], rows)


# 2. Tailles

def bench_sizes() -> None:
    d, Q = ecdsa.generate_keypair()
    ec_pub_c = len(ecdsa.encode_public_key(Q))
    ec_pub_u = 1 + 2 * 32
    ec_sig = len(ecdsa.encode_signature(ecdsa.sign(d, b"m")))
    priv, _ = ref.ecdsa_generate_keypair()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    der = statistics.mean(len(priv.sign(b"m%d" % i, ec.ECDSA(hashes.SHA256()))) for i in range(200))
    sk, pk = eddsa.generate_keypair()
    ed_sig = len(eddsa.sign(sk, b"m", pk))

    rows = [
        ["ECDSA secp256k1", 32, f"{ec_pub_c} (compressee) / {ec_pub_u}", f"{ec_sig} (r||s) / ~{der:.1f} (DER)", "128 bits"],
        ["EdDSA Ed25519", len(sk), len(pk), ed_sig, "~128 bits"],
    ]
    table("2. Tailles (octets)",
          ["Schema", "Cle privee", "Cle publique", "Signature", "Securite"], rows)
    for scheme, priv_s, pub_s, sig_s in (("ECDSA", 32, ec_pub_c, ec_sig), ("EdDSA", len(sk), len(pk), ed_sig)):
        record("taille", scheme, "-", "cle_privee", priv_s, "octets")
        record("taille", scheme, "-", "cle_publique", pub_s, "octets")
        record("taille", scheme, "-", "signature", sig_s, "octets")
    record("taille", "ECDSA", "cryptography", "signature_DER_moyenne", der, "octets")


# 3. Debit de validation d'un bloc

def _lib_verify_signature(scheme, public_key_hex, data, signature_hex, enforce_low_s=True):
    """Meme interface que chain.transaction.verify_signature, avec OpenSSL."""
    pub = bytes.fromhex(public_key_hex)
    sig = bytes.fromhex(signature_hex)
    if scheme == ECDSA:
        Q = ecdsa.decode_public_key(pub)
        rs = ecdsa.decode_signature(sig)
        if enforce_low_s and not ecdsa.is_low_s(rs[1]):
            return False
        return ref.ecdsa_verify(ref.ecdsa_public_from_point(Q), data, rs)
    return ref.eddsa_verify(ref.eddsa_public_from_bytes(pub), data, sig)


def _build_block(mix: str, n_tx: int):
    """Chaine dont le dernier bloc contient n_tx transactions du type demande."""
    bc = Blockchain(difficulty=1, reward=n_tx)
    senders = {ECDSA: Wallet(ECDSA, "A"), EDDSA: Wallet(EDDSA, "B")}
    for w in senders.values():
        bc.mine_pending(w.address)
    dest = Wallet(ECDSA, "dest").address
    for i in range(n_tx):
        scheme = mix if mix != "mixte" else (ECDSA if i % 2 == 0 else EDDSA)
        w = senders[scheme]
        bc.add_transaction(w.create_transaction(dest, 1, bc.next_nonce(w.address)))
    state_before = bc.state.copy()
    bc.mine_pending(dest)
    return bc, bc.chain[-2], bc.chain[-1], state_before


def bench_block_validation(n_tx: int, repeats: int) -> None:
    rows = []
    for mix in (ECDSA, EDDSA, "mixte"):
        bc, prev, block, state = _build_block(mix, n_tx)
        for impl in ("from scratch", "cryptography"):
            original = txmod.verify_signature
            if impl == "cryptography":
                txmod.verify_signature = _lib_verify_signature
            try:
                times = []
                for _ in range(repeats):
                    t0 = time.perf_counter()
                    bc.check_block(block, prev, state)
                    times.append(time.perf_counter() - t0)
            finally:
                txmod.verify_signature = original
            t = min(times)
            tps = n_tx / t
            rows.append([mix, impl, n_tx, f"{t * 1000:.1f}", f"{tps:,.0f}"])
            record("debit_bloc", mix, impl, f"validation_bloc_{n_tx}tx", t * 1000, "ms")
            record("debit_bloc", mix, impl, "debit", tps, "tx/s")
    table("3. Validation complete d'un bloc (meilleur de %d essais)" % repeats,
          ["Transactions", "Crypto", "Nb tx", "Temps (ms)", "Debit (tx/s)"], rows)


# 4. Fuite temporelle de la multiplication scalaire

def _scalar_with_weight(weight: int) -> int:
    """Scalaire de 256 bits avec exactement weight bits a 1."""
    positions = [255] + secrets.SystemRandom().sample(range(255), weight - 1)
    return sum(1 << p for p in positions)


def bench_timing_leak(iters: int) -> None:
    rows = []
    for curve_name, mul, ladder, G in (
        ("secp256k1", SECP256K1.mul, SECP256K1.mul_ladder, SECP256K1.G),
        ("Ed25519", ed.mul, ed.mul_ladder, ed.B),
    ):
        for weight in (32, 128, 224):
            ks = [_scalar_with_weight(weight) for _ in range(iters)]
            t_da = time_it(lambda i: mul(ks[i % iters], G), iters)
            t_ld = time_it(lambda i: ladder(ks[i % iters], G), iters)
            rows.append([curve_name, weight, f"{t_da:.2f}", f"{t_ld:.2f}"])
            record("fuite_temporelle", curve_name, "double-and-add", f"poids_{weight}", t_da, "ms")
            record("fuite_temporelle", curve_name, "echelle_montgomery", f"poids_{weight}", t_ld, "ms")
    table("4. Multiplication scalaire selon le nombre de bits a 1 du scalaire (ms)",
          ["Courbe", "Bits a 1 (sur 256)", "Double-and-add", "Echelle de Montgomery"], rows)
    print("   -> le temps du double-and-add depend du nombre de bits a 1 du secret,")
    print("      l'echelle de Montgomery fait la meme suite d'operations pour tout scalaire.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rapide", action="store_true", help="moins d'iterations (environ 10 s)")
    ap.add_argument("--csv", default=str(ROOT / "bench" / "results.csv"))
    args = ap.parse_args()

    it_ours, it_lib, n_tx, repeats, it_leak = (10, 300, 20, 2, 4) if args.rapide else (30, 2000, 50, 3, 10)

    print(f"Python {sys.version.split()[0]} - iterations : notre code {it_ours}, OpenSSL {it_lib}")
    bench_primitives(it_ours, it_lib)
    bench_sizes()
    bench_block_validation(n_tx, repeats)
    bench_timing_leak(it_leak)

    with open(args.csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(ROWS[0].keys()))
        w.writeheader()
        w.writerows(ROWS)
    print(f"\nResultats exportes dans {args.csv}")


if __name__ == "__main__":
    main()
