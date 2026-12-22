"""Capa de riesgo jurisdiccional con snapshots versionados (SHA-256 + fecha).

Fuentes:
- GAFI / FATF (listas negra y gris): no ofrece descarga masiva estable CSV/JSON;
  portal oficial: https://www.fatf-gafi.org/en/topics/high-risk-and-other-monitored-jurisdictions.html
- Terceros paises de alto riesgo AML/CFT de la UE (Reglamento Delegado (UE) 2016/1675):
  https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:02016R1675
- Lista UE de jurisdicciones no cooperadoras a efectos fiscales (Anexo I):
  https://www.consilium.europa.eu/en/policies/eu-list-of-non-cooperative-jurisdictions/
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from edd_screener.countries import country_code
from edd_screener.http_client import HardenedHttpClient
from edd_screener.models import Finding, SourceStatus
from edd_screener.sources.base import AdapterResult, SourceAdapter
from edd_screener.text_utils import clean_text, fold_text, iso_utc, sha256_bytes


def parse_jurisdiction_snapshot(
    data: bytes,
    *,
    expected_source: str,
    expected_sha256: str = "",
) -> tuple[list[dict[str, Any]], str, str]:
    """Valida y parsea un snapshot JSON de jurisdicciones de alto riesgo.

    Esquema esperado:
    {
      "source": "<id>",
      "snapshot_date": "YYYY-MM-DD",
      "official_url": "https://...",
      "license_note": "...",
      "entries": [{"code": "IR", "name": "Iran", "list_tier": "black|grey|high_risk|annex_i"}]
    }
    Devuelve (entries, snapshot_date, sha256).
    """
    actual_sha = sha256_bytes(data)
    if expected_sha256 and actual_sha.lower() != expected_sha256.strip().lower():
        raise ValueError(f"SHA-256 invalido para {expected_source}: esperado {expected_sha256[:12]}..., real {actual_sha[:12]}...")
    try:
        payload = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"JSON invalido en snapshot jurisdiccional {expected_source}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise ValueError(f"Snapshot {expected_source} sin campo lista 'entries'")
    snapshot_date = clean_text(payload.get("snapshot_date", ""), 32)
    entries: list[dict[str, Any]] = []
    for raw in payload["entries"]:
        if not isinstance(raw, dict):
            continue
        code = clean_text(raw.get("code", ""), 10).upper()
        name = clean_text(raw.get("name", ""), 160)
        tier = fold_text(raw.get("list_tier", "high_risk")) or "high_risk"
        if not code and not name:
            continue
        entries.append({
            "source": expected_source,
            "code": code,
            "name": name,
            "list_tier": tier,
            "notes": clean_text(raw.get("notes", ""), 300),
            "snapshot_date": snapshot_date,
        })
    return entries, snapshot_date, actual_sha


class _JurisdictionSnapshotAdapter(SourceAdapter):
    """Base para listas jurisdiccionales gestionadas como snapshots versionados con SHA-256."""

    category = "jurisdiction"
    supports_remote_fetch = False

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
                    detail="sin snapshot local configurado (esta fuente no dispone de descarga masiva oficial estable)",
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
                ),
                findings=[
                    Finding(
                        code="JURISDICTION_SOURCE_UNAVAILABLE",
                        severity="medium",
                        classification="coverage_gap",
                        bucket="coverage_gap",
                        reason_codes=("SOURCE_UNAVAILABLE",),
                        summary=f"Snapshot jurisdiccional {self.name} no encontrado: {path.name}",
                        source=self.name,
                        url=self.official_url,
                        retrieved_at=iso_utc(),
                    )
                ],
            )
        try:
            raw = path.read_bytes()
            records, snap_date, digest = parse_jurisdiction_snapshot(
                raw,
                expected_source=self.name,
                expected_sha256=expected_sha256,
            )
        except (OSError, ValueError) as exc:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="degraded",
                    detail=clean_text(str(exc), 260),
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                ),
                findings=[
                    Finding(
                        code="JURISDICTION_SOURCE_INVALID",
                        severity="medium",
                        classification="coverage_gap",
                        bucket="coverage_gap",
                        reason_codes=("SOURCE_INVALID_FORMAT",),
                        summary=f"Snapshot jurisdiccional {self.name} invalido: {clean_text(str(exc), 220)}",
                        source=self.name,
                        url=self.official_url,
                        retrieved_at=iso_utc(),
                    )
                ],
            )
        ok_count, threshold = self.validate_min_records(len(records), min_records)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if not ok_count:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="incomplete",
                    detail=f"registros insuficientes: {len(records)} < {threshold}",
                    items=len(records),
                    elapsed_ms=elapsed_ms,
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                    snapshot_sha256=digest,
                    snapshot_date=snap_date,
                    min_records=threshold,
                ),
                records=records,
                findings=[
                    Finding(
                        code="SOURCE_BELOW_MIN_RECORDS",
                        severity="medium",
                        classification="coverage_gap",
                        bucket="coverage_gap",
                        reason_codes=("SOURCE_BELOW_MIN_RECORDS",),
                        summary=f"Snapshot {self.name} por debajo del umbral minimo ({len(records)} < {threshold})",
                        source=self.name,
                        url=self.official_url,
                        retrieved_at=iso_utc(),
                    )
                ],
            )
        return AdapterResult(
            status=SourceStatus(
                source=self.name,
                category=self.category,
                status="ok",
                detail=f"snapshot local verificado ({snap_date or 'sin fecha'})",
                items=len(records),
                elapsed_ms=elapsed_ms,
                from_cache=True,
                url=self.official_url,
                retrieved_at=iso_utc(),
                snapshot_sha256=digest,
                snapshot_date=snap_date,
                min_records=threshold,
            ),
            records=records,
        )


class FatfJurisdictionsAdapter(_JurisdictionSnapshotAdapter):
    name = "fatf_lists"
    official_url = "https://www.fatf-gafi.org/en/topics/high-risk-and-other-monitored-jurisdictions.html"
    license_note = "Publicaciones publicas GAFI/FATF; sin descarga masiva CSV/JSON estable."
    default_min_records = 1


class EuHighRiskAmlAdapter(_JurisdictionSnapshotAdapter):
    name = "eu_aml_high_risk"
    official_url = "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:02016R1675"
    license_note = "EUR-Lex Reglamento Delegado (UE) 2016/1675 (Decision 2011/833/UE)."
    default_min_records = 1


class EuTaxNonCooperativeAdapter(_JurisdictionSnapshotAdapter):
    name = "eu_tax_non_cooperative"
    official_url = "https://www.consilium.europa.eu/en/policies/eu-list-of-non-cooperative-jurisdictions/"
    license_note = "Consejo de la UE Anexo I; datos publicos de reutilizacion institucional."
    default_min_records = 1


def match_entity_jurisdictions(
    entity_countries: Sequence[str],
    records: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compara paises/ISO de una entidad con registros jurisdiccionales cargados."""
    normalized_targets = {country_code(c) or fold_text(c).strip() for c in entity_countries if fold_text(c).strip()}
    if not normalized_targets:
        return []
    hits: list[dict[str, Any]] = []
    for rec in records:
        values = (rec.get("code", ""), rec.get("name", ""))
        if any((country_code(v) or fold_text(v).strip()) in normalized_targets for v in values if v):
            hits.append(dict(rec))
    return hits
