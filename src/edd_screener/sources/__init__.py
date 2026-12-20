"""Adaptadores de fuentes OSINT y regulatorias bajo la interfaz SourceAdapter.

Conectores futuros documentados (NO implementados todavia):
- BOE / BORME (Espana): actos societarios y nombramientos.
- Companies House (Reino Unido): API publica REST de registro mercantil y PSC.
- BODS / OpenOwnership: esquema estructurado de titularidad real (UBO).
"""

from __future__ import annotations

from edd_screener.sources.base import AdapterResult, SourceAdapter

__all__ = ["AdapterResult", "SourceAdapter"]
