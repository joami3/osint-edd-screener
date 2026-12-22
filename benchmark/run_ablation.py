"""Estudio de ablacion de classify_risk_text sobre titulares etiquetados (JSONL)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from edd_screener.risk_rules import classify_risk_text  # noqa: E402

DEFAULT_INPUT = Path(__file__).resolve().parent / "adverse_media_real.jsonl"
# Cada configuracion anade una regla a la anterior.
CONFIGS: dict[str, dict[str, bool]] = {
    "v0_raw": {"apply_preventive": False, "apply_context_window": False, "apply_cleared": False},
    "v1_preventive": {"apply_preventive": True, "apply_context_window": False, "apply_cleared": False},
    "v2_context_window": {"apply_preventive": True, "apply_context_window": True, "apply_cleared": False},
    "v3_full": {"apply_preventive": True, "apply_context_window": True, "apply_cleared": True},
}


def load_cases(path: Path, *, include_examples: bool) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            case = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"linea {number}: JSON no valido ({exc})") from exc
        if not isinstance(case, dict) or not isinstance(case.get("text"), str) or not case["text"].strip():
            raise ValueError(f"linea {number}: falta 'text'")
        if not isinstance(case.get("expected_risk"), bool):
            raise ValueError(f"linea {number}: 'expected_risk' debe ser true o false")
        if case.get("is_example") is True and not include_examples:
            continue
        cases.append({**case, "id": str(case.get("id") or f"linea {number}")})
    return cases


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def evaluate(cases: list[dict[str, Any]], flags: dict[str, bool]) -> dict[str, Any]:
    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    errors: list[dict[str, Any]] = []
    for case in cases:
        hits = classify_risk_text(case["text"], **flags)
        outcome = ("TP" if hits else "FN") if case["expected_risk"] else ("FP" if hits else "TN")
        counts[outcome] += 1
        if outcome in ("FP", "FN"):
            errors.append({"id": case["id"], "type": outcome, "keywords": [h["keyword"] for h in hits], "text": case["text"]})
    tp, fp, tn, fn = counts["TP"], counts["FP"], counts["TN"], counts["FN"]
    return {
        **counts,
        "Precision": ratio(tp, tp + fp),
        "Recall": ratio(tp, tp + fn),
        "F1": ratio(2 * tp, 2 * tp + fp + fn),
        "FPR": ratio(fp, fp + tn),
        "errors": errors,
    }


def _cell(value: float | None) -> str:
    return "n/d" if value is None else f"{value:.3f}"


def _print_table(label: str, results: dict[str, dict[str, Any]]) -> None:
    print(f"\n| {label} | TP | FP | TN | FN | Precision | Recall | F1 | FPR |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, res in results.items():
        cells = [str(res[k]) for k in ("TP", "FP", "TN", "FN")]
        cells += [_cell(res[k]) for k in ("Precision", "Recall", "F1", "FPR")]
        print(f"| {name} | {' | '.join(cells)} |")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="JSONL etiquetado (por defecto, adverse_media_real.jsonl)")
    parser.add_argument("--include-examples", action="store_true", help="evalua tambien los casos con is_example: true")
    args = parser.parse_args(argv)
    if args.input == DEFAULT_INPUT and not args.input.is_file():
        print(
            "El corpus real no se publica porque contiene datos personales (vease benchmark/README.md).\n"
            "Aporte un lote propio con --input, o pruebe el script con la plantilla:\n"
            "  python benchmark/run_ablation.py --input benchmark/adverse_media_real.template.jsonl --include-examples",
            file=sys.stderr,
        )
        return 2
    try:
        cases = load_cases(args.input, include_examples=args.include_examples)
    except (OSError, ValueError) as exc:
        print(f"Error leyendo {args.input}: {exc}", file=sys.stderr)
        return 2
    if not cases:
        print("Sin casos evaluables: los marcados is_example se ignoran salvo con --include-examples", file=sys.stderr)
        return 2

    examples = sum(1 for case in cases if case.get("is_example") is True)
    positives = sum(1 for case in cases if case["expected_risk"])
    print(f"Casos: {len(cases)} ({positives} con riesgo, {len(cases) - positives} sin riesgo)")
    if examples:
        print(f"AVISO: {examples} son ejemplos inventados; estas cifras solo comprueban que el script funciona.")
    results = {name: evaluate(cases, flags) for name, flags in CONFIGS.items()}
    _print_table("Config", results)
    languages = sorted({str(case.get("language") or "n/d") for case in cases})
    if len(languages) > 1:
        print("\nv3_full por idioma:")
        _print_table("Idioma", {
            lang: evaluate([c for c in cases if str(c.get("language") or "n/d") == lang], CONFIGS["v3_full"])
            for lang in languages
        })
    print("\nErrores de v3_full:")
    for err in results["v3_full"]["errors"]:
        detail = f" [{', '.join(err['keywords'])}]" if err["keywords"] else ""
        print(f"- {err['type']} {err['id']}{detail}: {err['text']}")
    if not results["v3_full"]["errors"]:
        print("- ninguno")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
