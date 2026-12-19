"""Menu principal du projet. Lancer : python main.py"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable

MENU = [
    ("Tests unitaires RFC 6979 (ECDSA) et RFC 8032 (EdDSA)", [PY, "-m", "pytest", "-v"]),
    ("Attaque : reutilisation du nonce ECDSA",               [PY, "attacks/nonce_reuse.py"]),
    ("Attaque : malleabilite et low-s",                      [PY, "attacks/malleability.py"]),
    ("Attaque : rejeu et nonce de compte",                   [PY, "attacks/replay.py"]),
    ("EdDSA face aux defauts de nonce",                      [PY, "attacks/eddsa_nonce.py"]),
    ("Mesures : temps, tailles, debit d'un bloc",            [PY, "bench/benchmark.py"]),
]


def main() -> None:
    while True:
        print("\n" + "=" * 62)
        print("  BLOCKCHAIN ECDSA / EdDSA - menu principal")
        print("=" * 62)
        for i, (label, _) in enumerate(MENU, start=1):
            print(f"  {i}. {label}")
        print("  0. Quitter")
        choice = input("\nTon choix : ").strip()
        if choice == "0":
            print("Au revoir.")
            return
        if not choice.isdigit() or not 1 <= int(choice) <= len(MENU):
            print("Choix invalide, tape un numero du menu.")
            continue
        label, cmd = MENU[int(choice) - 1]
        print(f"\n>>> {label}\n")
        subprocess.run(cmd, cwd=ROOT)
        input("\n(Entree pour revenir au menu)")


if __name__ == "__main__":
    main()
