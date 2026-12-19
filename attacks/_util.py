"""Affichage commun aux scripts d'attaque (et ajout de la racine du projet au chemin d'import)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class Printer:
    """Affiche seulement si verbose=True (les tests lancent les attaques sans affichage)."""

    def __init__(self, verbose: bool = True):
        self.verbose = verbose

    def title(self, text: str) -> None:
        if self.verbose:
            print("\n" + "=" * 70 + f"\n  {text}\n" + "=" * 70)

    def section(self, text: str) -> None:
        if self.verbose:
            print(f"\n--- {text} ---")

    def say(self, text: str = "") -> None:
        if self.verbose:
            print(f"  {text}")

    def ok(self, text: str) -> None:
        if self.verbose:
            print(f"  [OK] {text}")

    def bad(self, text: str) -> None:
        if self.verbose:
            print(f"  [X] {text}")

    def warn(self, text: str) -> None:
        if self.verbose:
            print(f"  [!] {text}")


def hx(x: int, width: int = 16) -> str:
    """Entier en hexadecimal abrege."""
    h = f"{x:064x}"
    return h[:width] + "..."
