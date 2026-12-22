"""Ejecuta los casos de examples/ dos veces (cache vacia y cache caliente) y mide tiempo y codigo de salida.

Los casos 01 y 02 consultan fuentes reales. El 03 apunta a un dominio .invalid y no necesita red.
Las salidas completas quedan en examples/<caso>/out/, ignorada por git. De cada caso se escribe ademas
examples/<caso>/resumen.md, una version publicable sin titulares de prensa, rutas ni configuracion.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
KYB_EDD = HERE.parent / "kyb_edd.py"
SHARED_CONFIG = HERE.parent / "config.example.json"
CARD_TITLE = "## Ficha ejecutiva (triaje humano)"
# Codigos de salida coherentes con cada caso; None = depende de la entidad elegida y de las fuentes.
CASES: dict[str, int | None] = {"01_clean_regulated": None, "02_known_enforcement": None, "03_degraded_exit20": 20}


def run_once(case: str, label: str) -> tuple[float, int]:
    folder = HERE / case
    own_config = folder / "edd_config.json"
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


def _cell(value: Any) -> str:
    return " ".join(str(value).split()).replace("|", "\\|")


def build_summary(case: str, output: Path, timing: str) -> str:
    """Resumen publicable de una corrida: ficha ejecutiva, coincidencias en listas y estado de las fuentes."""
    report = json.loads((output / "edd_report.json").read_text(encoding="utf-8"))
    markdown = (output / "edd_report.md").read_text(encoding="utf-8")
    card = markdown.split(CARD_TITLE, 1)[1].split("\n- **Generado:**", 1)[0].strip().splitlines()
    # Los titulares nombran a terceros: se conserva el recuento, no el texto.
    card = [
        line.split("Leer «", 1)[0] + "Leer las alertas de prensa (titulares omitidos)" if "Leer «" in line else line
        for line in card
    ]
    names = ", ".join(_cell(entity["name"]) for entity in report["entities"])
    lines = [
        f"# {case}", "",
        f"- **Entidad:** {names}", f"- **Corrida:** {report['generated_at']}, `{report['report_version']}`", f"- {timing}", "",
        "> Salida automática sin revisar. Una coincidencia no confirma identidad y una alerta no prueba un hecho.",
        "> Se omiten titulares, rutas y configuración.", "",
        "## Ficha ejecutiva", "", *card, "", "## Coincidencias en listas", "",
    ]
    matches = [match for entity in report["entities"] for match in entity["watchlist_matches"]]
    if matches:
        lines += ["| Fuente | Entrada | Referencia | Coincidencia | Similitud |", "|---|---|---|---|---:|"]
        lines += [
            f"| {_cell(m['source'])} | {_cell(m['primary_name'])}"
            + (f" (alias: {_cell(m['matched_name'])})" if m["matched_alias"] else "")
            + f" | {_cell(m['reference'])} "
            f"| {_cell(m['match_type'])} | {m['match_score']} |"
            for m in matches
        ]
    else:
        lines.append("Ninguna en las fuentes que respondieron.")
    lines += ["", "## Fuentes consultadas", "", "| Fuente | Estado | Registros | Duración (ms) |", "|---|---|---:|---:|"]
    lines += [
        f"| {_cell(s['source'])} | {_cell(s['status'])} | {s['items']} | {s['elapsed_ms']} |"
        for s in report["sources"] if s["status"] not in ("disabled", "skipped")
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--conservar-cache", action="store_true",
        help="no vacia la cache: retoma lo que falto si una fuente fallo (la duracion en frio deja de ser valida)",
    )
    parser.add_argument("cases", nargs="*", metavar="caso", help=f"casos a ejecutar (por defecto, todos): {', '.join(CASES)}")
    args = parser.parse_args(argv)
    unknown = sorted(set(args.cases) - set(CASES))
    if unknown:
        parser.error(f"casos desconocidos: {', '.join(unknown)}")

    rows: list[str] = []
    failed = False
    for case in args.cases or list(CASES):
        # La primera medicion exige partir de una cache vacia.
        if not args.conservar_cache:
            shutil.rmtree(HERE / case / "out", ignore_errors=True)
        print(f"{case}: en marcha; si GDELT esta saturado puede tardar varios minutos", flush=True)
        cold_seconds, cold_code = run_once(case, "frio")
        warm_seconds, warm_code = run_once(case, "cache")
        rows.append(f"| {case} | {cold_seconds:.1f} | {cold_code} | {warm_seconds:.1f} | {warm_code} |")
        output = HERE / case / "out" / "frio"
        if (output / "edd_report.json").is_file():
            first = "retomando la caché" if args.conservar_cache else "en frío"
            timing = f"**Código de salida:** `{cold_code}`. **Duración:** {first}, {cold_seconds:.1f} s; con caché, {warm_seconds:.1f} s"
            (HERE / case / "resumen.md").write_text(build_summary(case, output, timing), encoding="utf-8", newline="\n")
        else:
            print(f"{case}: la corrida no genero informe", file=sys.stderr)
            failed = True
        expected = CASES[case]
        if expected is not None and (cold_code, warm_code) != (expected, expected):
            print(f"{case}: se esperaba el codigo {expected}", file=sys.stderr)
            failed = True
    print(f"\n| Caso | {'Retomada' if args.conservar_cache else 'Frio'} (s) | Codigo | Con cache (s) | Codigo |")
    print("|---|---:|---:|---:|---:|")
    print("\n".join(rows))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
