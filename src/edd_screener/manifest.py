"""Construccion del manifiesto de reproducibilidad run_manifest.json."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from edd_screener import PARSER_VERSION, RULES_VERSION, __version__, risk_rules
from edd_screener.text_utils import iso_utc, sha256_file

REPO_ROOT = Path(__file__).resolve().parents[2]


def git_commit(repo_root: Path = REPO_ROOT) -> str:
    """Hash corto del commit, o "unknown" si no hay repositorio propio o git falla."""
    # Sin esta comprobacion, un paquete instalado dentro de otro repositorio registraria un commit ajeno.
    if not (repo_root / ".git").exists():
        return "unknown"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_root, capture_output=True, text=True, timeout=2, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    return proc.stdout.strip() or "unknown"


def ruleset_sha256() -> str:
    """SHA-256 del fichero de reglas en uso, o cadena vacia si no es accesible."""
    path = Path(risk_rules.__file__)
    return sha256_file(path) if path.is_file() else ""


def build_run_manifest(
    *,
    report: dict[str, Any],
    files_meta: Sequence[dict[str, Any]],
    output_dir: str,
    cache_dir: str,
    exit_code: int,
    replay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construye el objeto run_manifest.json con trazabilidad de snapshots y hashes.

    `replay` recoge lo necesario para `scripts/replay_from_manifest.py`; si no se aporta, el manifiesto
    sirve para auditar pero no para relanzar la corrida.
    """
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
            "record_count": int(st.get("items") or 0),
            "sha256": st.get("snapshot_sha256", ""),
            # Nombres anteriores a 2.1.0, conservados por compatibilidad.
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
        "engine_version": __version__,
        "git_commit": git_commit(),
        "ruleset_sha256": ruleset_sha256(),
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
        "replay": replay,
        "legal_notice": report.get("legal_notice", ""),
    }
