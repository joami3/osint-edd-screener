"""Interfaz comun SourceAdapter con soporte offline, cache, validacion estructural y fail-closed."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from edd_screener.http_client import HardenedHttpClient
from edd_screener.models import Finding, SourceStatus


@dataclass(frozen=True)
class AdapterResult:
    """Salida normalizada de cualquier SourceAdapter."""

    status: SourceStatus
    entries: list[dict[str, Any]] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class SourceAdapter(ABC):
    """Contrato base para fuentes de listas, jurisdicciones, debarment, supervisores y huella digital."""

    name: str
    category: str
    official_url: str
    license_note: str = ""
    default_min_records: int = 1
    supports_remote_fetch: bool = False

    def validate_min_records(self, count: int, min_records: int | None = None) -> tuple[bool, int]:
        threshold = self.default_min_records if min_records is None else max(0, int(min_records))
        return count >= threshold, threshold

    @abstractmethod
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
        """Carga y valida la fuente de forma fail-closed."""
