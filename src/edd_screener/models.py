"""Modelos inmutables y tipados para entidades, listas, hallazgos y estado de fuentes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class IdentifierRecord:
    """Identificador tipado con namespace normalizado y estado de validacion."""

    namespace: str
    raw_type: str
    value: str
    normalized: str
    valid_format: bool = True
    checksum_valid: bool | None = None


@dataclass(frozen=True)
class EntityRecord:
    """Entidad (sociedad o persona fisica) preparada para cribado OSINT/EDD."""

    entity_id: str
    kind: str
    name: str
    aliases: tuple[str, ...] = ()
    countries: tuple[str, ...] = ()
    identifiers: tuple[IdentifierRecord, ...] = ()
    domains: tuple[str, ...] = ()
    incorporation_date: str = ""
    roles: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "kind": self.kind,
            "name": self.name,
            "aliases": list(self.aliases),
            "countries": list(self.countries),
            "identifiers": [
                {
                    "type": ident.raw_type or ident.namespace,
                    "namespace": ident.namespace,
                    "value": ident.value,
                    "normalized": ident.normalized,
                    "valid_format": ident.valid_format,
                    "checksum_valid": ident.checksum_valid,
                }
                for ident in self.identifiers
            ],
            "domains": list(self.domains),
            "incorporation_date": self.incorporation_date,
            "roles": list(self.roles),
        }


@dataclass(frozen=True)
class WatchlistEntry:
    """Entrada normalizada de lista de sanciones, debarment, supervisor o watchlist."""

    source: str
    list_type: str
    entity_type: str
    primary_name: str
    aliases: tuple[str, ...] = ()
    countries: tuple[str, ...] = ()
    identifiers: tuple[IdentifierRecord, ...] = ()
    dates_of_birth: tuple[str, ...] = ()
    programs: tuple[str, ...] = ()
    remarks: str = ""
    reference: str = ""
    url: str = ""


@dataclass(frozen=True)
class SourceStatus:
    """Estado auditable de ejecucion y frescura de cada fuente consultada."""

    source: str
    category: str
    status: str  # ok | degraded | incomplete | unavailable | disabled | partial | skipped
    detail: str = ""
    items: int = 0
    elapsed_ms: int = 0
    from_cache: bool = False
    stale: bool = False
    retrieved_at: str = ""
    url: str = ""
    http_status: int | None = None
    snapshot_sha256: str = ""
    snapshot_date: str = ""
    min_records: int = 0
    not_modified_304: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "source": self.source,
            "category": self.category,
            "status": self.status,
            "detail": self.detail,
            "items": self.items,
            "elapsed_ms": self.elapsed_ms,
            "from_cache": self.from_cache,
            "stale": self.stale,
            "retrieved_at": self.retrieved_at,
            "url": self.url,
        }
        if self.http_status is not None:
            payload["http_status"] = self.http_status
        if self.snapshot_sha256:
            payload["snapshot_sha256"] = self.snapshot_sha256
        if self.snapshot_date:
            payload["snapshot_date"] = self.snapshot_date
        if self.min_records:
            payload["min_records"] = self.min_records
        if self.not_modified_304:
            payload["not_modified_304"] = True
        return payload


@dataclass(frozen=True)
class Finding:
    """Hallazgo estructurado con clasificacion, severidad y reason_codes auditables."""

    code: str
    severity: str
    classification: str
    summary: str
    bucket: str = "manual_review"  # hard_hit | manual_review | discarded | coverage_gap
    reason_codes: tuple[str, ...] = ()
    entity_id: str | None = None
    entity_name: str | None = None
    entity_kind: str | None = None
    source: str = ""
    url: str = ""
    retrieved_at: str = ""
    requires_human_review: bool = True
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "classification": self.classification,
            "bucket": self.bucket,
            "reason_codes": list(self.reason_codes),
            "summary": self.summary,
            "entity_id": self.entity_id,
            "entity_name": self.entity_name,
            "entity_kind": self.entity_kind,
            "source": self.source,
            "url": self.url,
            "retrieved_at": self.retrieved_at,
            "requires_human_review": self.requires_human_review,
            "details": dict(self.details),
        }
