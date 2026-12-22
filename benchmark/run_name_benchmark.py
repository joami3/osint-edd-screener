"""Evalua name_similarity en varios umbrales sobre pares dificiles curados. Solo informa."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from edd_screener.matching import name_similarity  # noqa: E402

PAIRS = Path(__file__).resolve().parent / "name_matching_pairs.jsonl"
THRESHOLDS = (0.75, 0.80, 0.85, 0.90, 0.92)
DEFAULT_THRESHOLD = 0.80  # watchlist_min_score = 80.0 en DEFAULT_CONFIG


def score_pairs(path: Path = PAIRS) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for row in rows:
        score, label = name_similarity(row["name_a"], row["name_b"], row["kind"])
        row.update(score=score / 100.0, label=label)
    return rows


def _ratio(numerator: int, denominator: int) -> str:
    return f"{numerator / denominator:.3f}" if denominator else "n/d"


def _print_rows(rows: list[dict[str, Any]], tag: str) -> None:
    for row in rows:
        print(f"- {tag} {row['id']} [{row['category']}] {row['score']:.3f} {row['label']}: "
              f"{row['name_a']!r} / {row['name_b']!r} ({row['note']})")


def main() -> int:
    rows = score_pairs()
    positives = sum(1 for row in rows if row["expected_match"])
    print(f"Pares: {len(rows)} ({positives} equivalentes, {len(rows) - positives} distintos). Conjunto curado a mano con")
    print("casos dificiles: las cifras no estiman el rendimiento con datos reales.")
    print("\n| Umbral | TP | FP | de ellos, revision justificada | TN | FN | Precision | Recall |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for threshold in THRESHOLDS:
        tp = sum(1 for r in rows if r["expected_match"] and r["score"] >= threshold)
        fp = sum(1 for r in rows if not r["expected_match"] and r["score"] >= threshold)
        justified = sum(1 for r in rows if r.get("review_justified") and r["score"] >= threshold)
        fn, tn = positives - tp, len(rows) - positives - fp
        print(f"| {threshold:.2f} | {tp} | {fp} | {justified} | {tn} | {fn} | {_ratio(tp, tp + fp)} | {_ratio(tp, tp + fn)} |")
    # Pares distintos en rigor, pero que un analista debe ver: que salten es el comportamiento buscado.
    review = [r for r in rows if r.get("review_justified") and r["score"] >= DEFAULT_THRESHOLD]
    print(f"\nCoincidencias que justifican revision humana, no fallos ({DEFAULT_THRESHOLD:.2f}):")
    _print_rows(review, "REVISAR")
    failures = [r for r in rows if (r["score"] >= DEFAULT_THRESHOLD) != r["expected_match"] and r not in review]
    print(f"\nFallos con el umbral por defecto ({DEFAULT_THRESHOLD:.2f}):")
    _print_rows([r for r in failures if r["expected_match"]], "FN")
    _print_rows([r for r in failures if not r["expected_match"]], "FP")
    if not failures:
        print("- ninguno")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
