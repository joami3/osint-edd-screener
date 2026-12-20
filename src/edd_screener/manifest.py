"""Construccion del manifiesto de reproducibilidad run_manifest.json."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from edd_screener import PARSER_VERSION, RULES_VERSION, __version__
from edd_screener.text_utils import iso_utc


def build_run_manifest(
    *,
    report: dict[str, Any],
    files_meta: Sequence[dict[str, Any]],
    output_dir: str,
    cache_dir: str,
    exit_code: int,
) -> dict[str, Any]:
    """Construye el objeto run_manifest.json con trazabilidad de snapshots y hashes."""
    sources_raw = report.get("sources") or []
    sources_manifest: list[dict[str, Any]] = []
    for st in sources_raw:
        if not isinstance(st, dict):
            continue
        sources_manifest.append({
            "source": st.get("source", ""),
            "category": st.get("category", ""),
            "status": st.get("status", ""),
            "url": st.get("url", ""),
            "http_status": st.get("http_status"),
            "records_loaded": int(st.get("items") or 0),
            "snapshot_sha256": st.get("snapshot_sha256", ""),
            "snapshot_date": st.get("snapshot_date", ""),
            "from_cache": bool(st.get("from_cache", False)),
            "stale": bool(st.get("stale", False)),
            "retrieved_at": st.get("retrieved_at", ""),
            "detail": st.get("detail", ""),
        })

    overall = report.get("overall") or {}
    return {
        "manifest_version": 2,
        "schema": "osint-edd-screener/run_manifest",
        "tool_version": __version__,
        "rules_version": RULES_VERSION,
        "parser_version": PARSER_VERSION,
        "timestamp_utc": str(report.get("generated_at") or iso_utc()),
        "exit_code": int(exit_code),
        "input": report.get("input"),
        "output_dir": output_dir,
        "cache_dir": cache_dir,
        "overall": {
            "risk_score": overall.get("risk_score"),
            "risk_level": overall.get("risk_level"),
            "screening_complete": bool(overall.get("screening_complete", False)),
            "degraded_sources": overall.get("degraded_sources") or [],
            "alert_count": overall.get("alert_count", 0),
            "hard_hits_count": overall.get("hard_hits_count", 0),
            "manual_review_count": overall.get("manual_review_count", 0),
            "discarded_count": overall.get("discarded_count", 0),
        },
        "sources": sources_manifest,
        "outputs": list(files_meta),
        "options": report.get("options"),
        "legal_notice": report.get("legal_notice", ""),
    }
