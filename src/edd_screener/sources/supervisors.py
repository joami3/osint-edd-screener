"""Adaptadores aislados para alertas de supervisores financieros (CNMV / FCA; extensible a IOSCO).

Ni CNMV ni FCA ofrecen descarga masiva publica directa en CSV/JSON/XML.
Los parsers operan sobre snapshots locales configurables (--local-file / config.json)
sin realizar scraping fragil ni eludir condiciones de uso.
"""

from __future__ import annotations

import csv
import io
import json
import time
from pathlib import Path
from typing import Any

from edd_screener.http_client import HardenedHttpClient
from edd_screener.models import SourceStatus
from edd_screener.sources.base import AdapterResult, SourceAdapter
from edd_screener.text_utils import clean_text, iso_utc, normalize_domain, sha256_bytes
from edd_screener.validation import looks_like_html


def parse_supervisor_warnings(data: bytes, *, source_name: str, default_url: str) -> list[dict[str, Any]]:
    """Parser normalizado CSV/JSON para advertencias de entidades no autorizadas."""
    if not data or not data.strip():
        raise ValueError(f"{source_name} vacio")
    if looks_like_html(data):
        raise ValueError(f"{source_name} recibio HTML en lugar de CSV/JSON")
    stripped = data.lstrip()
    entries: list[dict[str, Any]] = []
    if stripped.startswith((b"{", b"[")):
        payload = json.loads(data.decode("utf-8-sig"))
        rows = payload.get("warnings", payload.get("entries", [])) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ValueError(f"JSON {source_name} sin lista de advertencias")
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = clean_text(row.get("name") or row.get("entity_name") or "", 300)
            if not name:
                continue
            domain = normalize_domain(str(row.get("website") or row.get("domain") or ""))
            entries.append({
                "source": source_name,
                "list_type": "regulatory",
                "entity_type": "company",
                "primary_name": name,
                "aliases": [clean_text(a, 300) for a in (row.get("aliases") or []) if clean_text(a, 300)],
                "countries": [clean_text(row.get("country", ""), 60)] if row.get("country") else [],
                "identifiers": [],
                "programs": [clean_text(row.get("warning_type") or "unauthorized_entity", 120)],
                "remarks": clean_text(f"{row.get('date', '')} {domain}".strip(), 240),
                "reference": clean_text(row.get("reference") or row.get("id") or "", 80),
                "url": clean_text(row.get("url", ""), 500) or default_url,
            })
        return entries

    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError(f"CSV {source_name} sin cabecera")
    fields = {f.strip().lower() for f in reader.fieldnames if f}
    if not (fields & {"name", "entity_name"}):
        raise ValueError(f"CSV {source_name} sin columna 'name' o 'entity_name'")
    for row in reader:
        norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        name = clean_text(norm.get("name") or norm.get("entity_name") or "", 300)
        if not name:
            continue
        domain = normalize_domain(norm.get("website") or norm.get("domain") or "")
        entries.append({
            "source": source_name,
            "list_type": "regulatory",
            "entity_type": "company",
            "primary_name": name,
            "aliases": [],
            "countries": [clean_text(norm.get("country", ""), 60)] if norm.get("country") else [],
            "identifiers": [],
            "programs": [clean_text(norm.get("warning_type") or "unauthorized_entity", 120)],
            "remarks": clean_text(f"{norm.get('date', '')} {domain}".strip(), 240),
            "reference": clean_text(norm.get("reference") or norm.get("id") or "", 80),
            "url": clean_text(norm.get("url", ""), 500) or default_url,
        })
    return entries


class _SupervisorSnapshotAdapter(SourceAdapter):
    category = "supervisor"
    supports_remote_fetch = False
    default_min_records = 1

    def load(
        self,
        client: HardenedHttpClient | None = None,
        *,
        offline: bool = False,
        local_file: Path | None = None,
        min_records: int | None = None,
        expected_sha256: str = "",
        config: dict[str, Any] | None = None,
    ) -> AdapterResult:
        del client, offline, config
        t0 = time.monotonic()
        if local_file is None:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="disabled",
                    detail="sin snapshot local configurado (sin exportacion masiva oficial directa; fetcher remoto placeholder)",
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                )
            )
        path = Path(local_file)
        if not path.is_file():
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="degraded",
                    detail=f"snapshot no encontrado: {path.name}",
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                )
            )
        try:
            raw = path.read_bytes()
            digest = sha256_bytes(raw)
            if expected_sha256 and digest.lower() != expected_sha256.strip().lower():
                raise ValueError(f"SHA-256 invalido para {self.name}")
            entries = parse_supervisor_warnings(raw, source_name=self.name, default_url=self.official_url)
        except (OSError, ValueError) as exc:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="degraded",
                    detail=clean_text(str(exc), 240),
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                )
            )
        ok_count, threshold = self.validate_min_records(len(entries), min_records)
        return AdapterResult(
            status=SourceStatus(
                source=self.name,
                category=self.category,
                status="ok" if ok_count else "incomplete",
                detail="snapshot local cargado" if ok_count else f"registros insuficientes ({len(entries)} < {threshold})",
                items=len(entries),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                from_cache=True,
                url=self.official_url,
                retrieved_at=iso_utc(),
                snapshot_sha256=digest,
                min_records=threshold,
            ),
            entries=entries,
        )


class CnmvWarningsAdapter(_SupervisorSnapshotAdapter):
    name = "cnmv_warnings"
    official_url = "https://www.cnmv.es/"
    license_note = "CNMV no ofrece descarga masiva CSV/JSON/XML directa; usar snapshot local autorizado."


class FcaWarningsAdapter(_SupervisorSnapshotAdapter):
    name = "fca_warnings"
    official_url = "https://www.fca.org.uk/"
    license_note = "FCA no ofrece descarga masiva directa de su Warning List; usar snapshot local."
