"""Ejecuta los casos de examples/ dos veces (cache vacia y cache caliente) y mide tiempo y codigo de salida.

Los casos 01 y 02 consultan fuentes reales. El 03 apunta a un dominio .invalid y no necesita red.
Las salidas quedan en examples/<caso>/out/ (ignorado por git: puede contener datos personales).
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
KYB_EDD = HERE.parent / "kyb_edd.py"
SHARED_CONFIG = HERE.parent / "config.example.json"
PLACEHOLDER = "[PENDIENTE"
# Codigos de salida coherentes con cada caso; None = depende de la entidad elegida y de las fuentes.
CASES: dict[str, int | None] = {"01_clean_regulated": None, "02_known_enforcement": None, "03_degraded_exit20": 20}


def run_once(case: str, label: str) -> tuple[float, int]:
    folder = HERE / case
    own_config = folder / "config.json"
    command = [
        sys.executable, str(KYB_EDD),
        "--input", str(folder / "ficha.json"),
        "--config", str(own_config if own_config.is_file() else SHARED_CONFIG),
        "--cache-dir", str(folder / "out" / "cache"),
        "--output", str(folder / "out" / label),
    ]
    start = time.perf_counter()
    code = subprocess.run(command, check=False).returncode
    return time.perf_counter() - start, code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cases", nargs="*", metavar="caso", help=f"casos a ejecutar (por defecto, todos): {', '.join(CASES)}")
    args = parser.parse_args(argv)
    unknown = sorted(set(args.cases) - set(CASES))
    if unknown:
        parser.error(f"casos desconocidos: {', '.join(unknown)}")

    rows: list[str] = []
    failed = False
    for case in args.cases or list(CASES):
        if PLACEHOLDER in (HERE / case / "ficha.json").read_text(encoding="utf-8"):
            rows.append(f"| {case} | sin ejecutar: complete ficha.json | | | |")
            failed = True
            continue
        # La primera medicion exige partir de una cache vacia.
        shutil.rmtree(HERE / case / "out", ignore_errors=True)
        cold_seconds, cold_code = run_once(case, "frio")
        warm_seconds, warm_code = run_once(case, "cache")
        rows.append(f"| {case} | {cold_seconds:.1f} | {cold_code} | {warm_seconds:.1f} | {warm_code} |")
        expected = CASES[case]
        if expected is not None and (cold_code, warm_code) != (expected, expected):
            print(f"{case}: se esperaba el codigo {expected}", file=sys.stderr)
            failed = True
    print("\n| Caso | Frio (s) | Codigo | Con cache (s) | Codigo |")
    print("|---|---:|---:|---:|---:|")
    print("\n".join(rows))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
