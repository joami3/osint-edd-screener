"""Ejecuta el mini-benchmark sintetico y reporta precision, recall, FPR y errores."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from edd_screener.matching import evaluate_match_decision, name_similarity  # noqa: E402
from edd_screener.risk_rules import classify_risk_text  # noqa: E402


def _metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "tp": float(tp),
        "fp": float(fp),
        "tn": float(tn),
        "fn": float(fn),
    }


def run_benchmark(cases_path: Path | None = None, *, min_score: float = 80.0) -> dict[str, Any]:
    path = cases_path or (Path(__file__).resolve().parent / "cases.json")
    data = json.loads(path.read_text(encoding="utf-8"))

    em_tp = em_fp = em_tn = em_fn = 0
    em_errors: list[dict[str, Any]] = []
    for case in data.get("entity_matching_cases") or []:
        score, label = name_similarity(case["query"], case["candidate"], case["kind"])
        decision = evaluate_match_decision(
            entity_name=case["query"],
            entry_name=case["candidate"],
            entity_kind=case["kind"],
            score=score,
            match_type=label,
            identifier_matched=False,
            entity_countries=[case["query_country"]] if case.get("query_country") else (),
            entry_countries=[case["candidate_country"]] if case.get("candidate_country") else (),
            min_score=min_score,
        )
        predicted = decision.bucket != "discarded"
        expected = bool(case["expected_match"])
        if predicted and expected:
            em_tp += 1
        elif predicted and not expected:
            em_fp += 1
            em_errors.append({"id": case["id"], "type": "FP", "score": score, "note": case.get("note", "")})
        elif not predicted and tn_cond(expected):
            em_tn += 1
        else:
            em_fn += 1
            em_errors.append({"id": case["id"], "type": "FN", "score": score, "note": case.get("note", "")})

    am_tp = am_fp = am_tn = am_fn = 0
    am_errors: list[dict[str, Any]] = []
    for case in data.get("adverse_media_cases") or []:
        hits = classify_risk_text(case["text"])
        predicted = bool(hits)
        expected = bool(case["expected_risk"])
        if predicted and expected:
            am_tp += 1
        elif predicted and not expected:
            am_fp += 1
            am_errors.append({
                "id": case["id"],
                "type": "FP",
                "keywords": [h["keyword"] for h in hits],
                "note": case.get("note", ""),
            })
        elif not predicted and not expected:
            am_tn += 1
        else:
            am_fn += 1
            am_errors.append({"id": case["id"], "type": "FN", "note": case.get("note", "")})

    return {
        "benchmark_version": data.get("benchmark_version", "1.0.0"),
        "entity_matching": {**_metrics(em_tp, em_fp, em_tn, em_fn), "errors": em_errors},
        "adverse_media": {**_metrics(am_tp, am_fp, am_tn, am_fn), "errors": am_errors},
    }


def tn_cond(expected: bool) -> bool:
    return not expected


def main() -> int:
    result = run_benchmark()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
