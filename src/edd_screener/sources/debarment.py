"""Adaptadores de control de exportaciones e inhabilitacion (debarment).

Fuentes verificadas:
- U.S. Consolidated Screening List (CSL):
  Portal de descarga: https://www.trade.gov/consolidated-screening-list
  API oficial (requiere clave gratuita subscription-key de developer.trade.gov):
  https://data.trade.gov/consolidated_screening_list/v1/search
  Licencia: dominio publico del Gobierno de EE. UU. (ITA Terms of Service).
- Banco Mundial (entidades inhabilitadas):
  Portal oficial: https://documents.worldbank.org/en/projects-operations/procurement/debarred-firms
  Sin endpoint bulk CSV/JSON documentado directamente en data.worldbank.org;
  se soporta snapshot local estructurado (JSON/CSV) sin scraping fragil.
- UE EDES (opcional):
  Portal oficial: https://commission.europa.eu/strategy-and-policy/eu-budget/how-it-works/annual-budget/financial-regulation/edes_en
  La base completa esta restringida; conector opcional contra snapshot local CSV/JSON.
"""

from __future__ import annotations

import csv
import io
import json
import os
import time
from pathlib import Path
from typing import Any

from edd_screener.http_client import HardenedHttpClient
from edd_screener.models import Finding, SourceStatus
from edd_screener.sources.base import AdapterResult, SourceAdapter
from edd_screener.text_utils import clean_text, fold_text, iso_utc, sha256_bytes
from edd_screener.validation import looks_like_html


def parse_us_csl_payload(data: bytes) -> list[dict[str, Any]]:
    """Parsea CSV o JSON oficial de U.S. Consolidated Screening List (CSL)."""
    if not data or not data.strip():
        raise ValueError("CSL vacio")
    if looks_like_html(data):
        raise ValueError("CSL recibio HTML en lugar de CSV/JSON")
    stripped = data.lstrip()
    entries: list[dict[str, Any]] = []
    if stripped.startswith((b"{", b"[")):
        payload = json.loads(data.decode("utf-8-sig"))
        rows = payload.get("results", []) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ValueError("JSON CSL sin lista 'results'")
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = clean_text(row.get("name", ""), 300)
            if not name:
                continue
            raw_type = fold_text(row.get("type", ""))
            etype = "person" if "individual" in raw_type else ("company" if raw_type else "unknown")
            alt_names = row.get("alt_names") or []
            if isinstance(alt_names, str):
                alt_names = [a.strip() for a in alt_names.split(";") if a.strip()]
            countries = []
            for addr in row.get("addresses") or []:
                if isinstance(addr, dict) and addr.get("country"):
                    countries.append(clean_text(addr["country"], 60))
            if row.get("country"):
                countries.append(clean_text(row["country"], 60))
            ids = []
            for ident in row.get("ids") or []:
                if isinstance(ident, dict) and ident.get("number"):
                    ids.append({"type": clean_text(ident.get("type", "id"), 60), "value": clean_text(ident["number"], 100)})
            entries.append({
                "source": "us_csl",
                "list_type": "sanctions",
                "entity_type": etype,
                "primary_name": name,
                "aliases": [clean_text(a, 300) for a in alt_names if clean_text(a, 300)],
                "countries": list(dict.fromkeys(countries)),
                "identifiers": ids,
                "programs": [clean_text(p, 100) for p in (row.get("programs") or []) if clean_text(p, 100)],
                "reference": clean_text(row.get("id", ""), 80),
                "url": clean_text(row.get("source_list_url", ""), 500) or "https://www.trade.gov/consolidated-screening-list",
            })
        return entries

    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "name" not in {f.strip().lower() for f in reader.fieldnames if f}:
        raise ValueError("CSV CSL sin cabecera 'name' reconocible")
    for row in reader:
        norm_row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        name = clean_text(norm_row.get("name", ""), 300)
        if not name:
            continue
        raw_type = fold_text(norm_row.get("type", ""))
        etype = "person" if "individual" in raw_type else ("company" if raw_type else "unknown")
        alt_raw = norm_row.get("alt_names", "")
        aliases = [clean_text(a, 300) for a in alt_raw.split(";") if clean_text(a, 300)]
        countries = [clean_text(c, 60) for c in norm_row.get("citizenships", "").split(";") if clean_text(c, 60)]
        if norm_row.get("country"):
            countries.append(clean_text(norm_row["country"], 60))
        programs = [clean_text(p, 100) for p in norm_row.get("programs", "").split(";") if clean_text(p, 100)]
        entries.append({
            "source": "us_csl",
            "list_type": "sanctions",
            "entity_type": etype,
            "primary_name": name,
            "aliases": aliases,
            "countries": list(dict.fromkeys(countries)),
            "identifiers": [],
            "programs": programs,
            "reference": clean_text(norm_row.get("id", ""), 80),
            "url": "https://www.trade.gov/consolidated-screening-list",
        })
    return entries


def _parse_debarment_local(data: bytes, source_name: str, default_url: str) -> list[dict[str, Any]]:
    """Parsea CSV o JSON normalizado de listas de inhabilitacion (Banco Mundial / UE EDES)."""
    if not data or not data.strip():
        raise ValueError(f"{source_name} vacio")
    if looks_like_html(data):
        raise ValueError(f"{source_name} recibio HTML en lugar de CSV/JSON")
    stripped = data.lstrip()
    entries: list[dict[str, Any]] = []
    if stripped.startswith((b"{", b"[")):
        payload = json.loads(data.decode("utf-8-sig"))
        rows = payload.get("entries", payload.get("results", [])) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ValueError(f"JSON {source_name} sin lista de entradas")
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = clean_text(row.get("name") or row.get("firm_name") or row.get("primary_name") or "", 300)
            if not name:
                continue
            raw_kind = fold_text(row.get("entity_type") or row.get("kind") or row.get("schema") or "company")
            etype = "person" if "person" in raw_kind or "individual" in raw_kind else "company"
            country = clean_text(row.get("country") or row.get("countries") or "", 120)
            countries = [country] if isinstance(country, str) and country else []
            ref = clean_text(row.get("reference") or row.get("id") or row.get("supp_id") or "", 80)
            entries.append({
                "source": source_name,
                "list_type": "debarment",
                "entity_type": etype,
                "primary_name": name,
                "aliases": [clean_text(a, 300) for a in (row.get("aliases") or []) if clean_text(a, 300)],
                "countries": countries,
                "identifiers": [],
                "programs": [clean_text(row.get("grounds") or row.get("program") or "debarment", 160)],
                "reference": ref,
                "url": clean_text(row.get("url", ""), 500) or default_url,
            })
        return entries

    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError(f"CSV {source_name} sin cabecera")
    fields = {f.strip().lower() for f in reader.fieldnames if f}
    if not (fields & {"name", "firm_name", "primary_name"}):
        raise ValueError(f"CSV {source_name} sin columna de nombre ('name'/'firm_name'/'primary_name')")
    for row in reader:
        norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        name = clean_text(norm.get("name") or norm.get("firm_name") or norm.get("primary_name") or "", 300)
        if not name:
            continue
        country = clean_text(norm.get("country") or norm.get("countries") or "", 120)
        entries.append({
            "source": source_name,
            "list_type": "debarment",
            "entity_type": "company",
            "primary_name": name,
            "aliases": [],
            "countries": [country] if country else [],
            "identifiers": [],
            "programs": [clean_text(norm.get("grounds") or norm.get("program") or "debarment", 160)],
            "reference": clean_text(norm.get("id") or norm.get("reference") or "", 80),
            "url": default_url,
        })
    return entries


class UsCslAdapter(SourceAdapter):
    name = "us_csl"
    category = "debarment"
    official_url = "https://www.trade.gov/consolidated-screening-list"
    api_url = "https://data.trade.gov/consolidated_screening_list/v1/search"
    license_note = "Public U.S. Government Data (ITA Terms of Service)."
    default_min_records = 1
    supports_remote_fetch = True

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
        t0 = time.monotonic()
        if local_file is not None:
            path = Path(local_file)
            if not path.is_file():
                return AdapterResult(
                    status=SourceStatus(
                        source=self.name,
                        category=self.category,
                        status="degraded",
                        detail=f"archivo local CSL no encontrado: {path.name}",
                        url=self.official_url,
                        retrieved_at=iso_utc(),
                    )
                )
            try:
                raw = path.read_bytes()
                digest = sha256_bytes(raw)
                if expected_sha256 and digest.lower() != expected_sha256.strip().lower():
                    raise ValueError("SHA-256 invalido para archivo CSL local")
                entries = parse_us_csl_payload(raw)
            except (OSError, ValueError) as exc:
                return AdapterResult(
                    status=SourceStatus(
                        source=self.name,
                        category=self.category,
                        status="degraded",
                        detail=clean_text(str(exc), 260),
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
                    detail="CSL local cargado" if ok_count else f"registros insuficientes ({len(entries)} < {threshold})",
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

        api_key = ((config or {}).get("api_keys") or {}).get("us_csl") or os.environ.get("CSL_API_KEY", "")
        query = (config or {}).get("query") or ""
        if not api_key:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="disabled",
                    detail="sin --local-file ni CSL_API_KEY configurada (requerida para API data.trade.gov)",
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                )
            )
        if client is None or offline:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="disabled",
                    detail="modo offline sin archivo local CSL",
                    url=self.api_url,
                    retrieved_at=iso_utc(),
                )
            )
        resp = client.request(
            self.api_url,
            params={"name": query, "size": 50} if query else {"size": 50},
            headers={"subscription-key": str(api_key)},
        )
        if not resp.ok:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="degraded",
                    detail=resp.error or f"HTTP {resp.status}",
                    url=self.api_url,
                    http_status=resp.status,
                    retrieved_at=resp.fetched_at or iso_utc(),
                ),
                findings=[
                    Finding(
                        code="SOURCE_UNAVAILABLE",
                        severity="medium",
                        classification="coverage_gap",
                        bucket="coverage_gap",
                        reason_codes=("SOURCE_UNAVAILABLE",),
                        summary=f"U.S. CSL no disponible: {resp.error or resp.status}",
                        source=self.name,
                        url=self.api_url,
                        retrieved_at=resp.fetched_at or iso_utc(),
                    )
                ],
            )
        try:
            entries = parse_us_csl_payload(resp.content)
        except ValueError as exc:
            return AdapterResult(
                status=SourceStatus(
                    source=self.name,
                    category=self.category,
                    status="degraded",
                    detail=clean_text(str(exc), 240),
                    url=self.api_url,
                    http_status=resp.status,
                    retrieved_at=resp.fetched_at or iso_utc(),
                    snapshot_sha256=resp.sha256,
                )
            )
        return AdapterResult(
            status=SourceStatus(
                source=self.name,
                category=self.category,
                status="ok",
                detail="U.S. CSL API consultada",
                items=len(entries),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                from_cache=resp.from_cache,
                url=self.api_url,
                http_status=resp.status,
                retrieved_at=resp.fetched_at or iso_utc(),
                snapshot_sha256=resp.sha256,
            ),
            entries=entries,
        )


class _LocalDebarmentAdapter(SourceAdapter):
    category = "debarment"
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
                    detail="sin snapshot local configurado (descarga remota no documentada/estable; fetcher remoto como placeholder)",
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
                    detail=f"snapshot local no encontrado: {path.name}",
                    url=self.official_url,
                    retrieved_at=iso_utc(),
                )
            )
        try:
            raw = path.read_bytes()
            digest = sha256_bytes(raw)
            if expected_sha256 and digest.lower() != expected_sha256.strip().lower():
                raise ValueError(f"SHA-256 invalido para {self.name}")
            entries = _parse_debarment_local(raw, self.name, self.official_url)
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


class WorldBankDebarredAdapter(_LocalDebarmentAdapter):
    name = "worldbank_debarred"
    official_url = "https://documents.worldbank.org/en/projects-operations/procurement/debarred-firms"
    license_note = "Portal publico Banco Mundial; sin API bulk documentada en data.worldbank.org."


class EuEdesAdapter(_LocalDebarmentAdapter):
    name = "eu_edes"
    official_url = "https://commission.europa.eu/strategy-and-policy/eu-budget/how-it-works/annual-budget/financial-regulation/edes_en"
    license_note = "Publicacion limitada de la Comision Europea; base completa EDES-DB restringida."
