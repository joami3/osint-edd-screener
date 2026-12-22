"""Contrato opcional para un reordenador externo de hallazgos.

El proyecto no incluye ninguna implementacion ni SDK y `kyb_edd.py` no invoca este modulo: esta
desactivado por defecto. Quien lo conecte implementa `FindingReranker`, valida la salida externa con
`validate_rerank_payload` y la aplica con `apply_rerank_safe`.

Invariantes (fail-closed) de `apply_rerank_safe`:
- no elimina hallazgos ni modifica los existentes: devuelve copias en otro orden;
- no altera `score` ni `severity`;
- un hit duro (watchlist, sancion, PEP, debarment) o un hueco de cobertura conserva prioridad `high`
  diga lo que diga el reordenador.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol, cast, get_args

Involvement = Literal["subject", "counterparty", "preventive", "cleared", "unrelated"]
ReviewPriority = Literal["high", "medium", "low"]

INVOLVEMENT_VALUES: tuple[str, ...] = get_args(Involvement)
MAX_FINDING_ID_CHARS = 64
MAX_RATIONALE_CHARS = 500
MAX_DECISIONS = 5000

_DECISION_FIELDS = frozenset({"finding_id", "involvement", "rationale"})
_PRIORITY_BY_INVOLVEMENT: dict[Involvement, ReviewPriority] = {
    "subject": "high",
    "counterparty": "medium",
    "preventive": "low",
    "cleared": "low",
    "unrelated": "low",
}
_PRIORITY_ORDER: dict[ReviewPriority, int] = {"high": 0, "medium": 1, "low": 2}
_PROTECTED_CLASSIFICATIONS = frozenset({"watchlist_match", "coverage_gap"})
_PROTECTED_BUCKETS = frozenset({"hard_hit", "coverage_gap"})
_PROTECTED_CODES = frozenset({
    "SANCTIONS_POTENTIAL_MATCH", "PEP_POTENTIAL_MATCH", "WATCHLIST_POTENTIAL_MATCH",
})


@dataclass(frozen=True)
class RerankDecision:
    """Opinion del reordenador sobre el papel de la entidad en un hallazgo."""

    finding_id: str
    involvement: Involvement
    rationale: str


class FindingReranker(Protocol):
    """Interfaz que debe cumplir un reordenador externo."""

    def rerank(self, findings: Sequence[Mapping[str, Any]]) -> Sequence[RerankDecision]:
        """Devuelve como maximo una decision por hallazgo, identificada por `finding_id`."""
        ...


def _required_text(raw: Mapping[str, object], field: str, max_chars: int, where: str) -> str:
    value = raw[field]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{field}: se esperaba texto no vacio")
    if len(value) > max_chars:
        raise ValueError(f"{where}.{field}: supera {max_chars} caracteres")
    return value


def validate_rerank_payload(raw: object) -> tuple[RerankDecision, ...]:
    """Valida `{"decisions": [{"finding_id", "involvement", "rationale"}, ...]}`.

    Lanza `ValueError` ante campos ausentes o desconocidos, tipos, valores o longitudes no validos y
    `finding_id` repetidos. Una sola decision invalida rechaza el lote completo.
    """
    if not isinstance(raw, dict) or set(raw) != {"decisions"}:
        raise ValueError("payload: se esperaba un objeto con el unico campo 'decisions'")
    items = raw["decisions"]
    if not isinstance(items, list):
        raise ValueError("decisions: se esperaba una lista")
    if len(items) > MAX_DECISIONS:
        raise ValueError(f"decisions: supera {MAX_DECISIONS} elementos")
    decisions: list[RerankDecision] = []
    seen: set[str] = set()
    for idx, item in enumerate(items):
        where = f"decisions[{idx}]"
        if not isinstance(item, dict) or set(item) != _DECISION_FIELDS:
            raise ValueError(f"{where}: campos esperados {sorted(_DECISION_FIELDS)}")
        finding_id = _required_text(item, "finding_id", MAX_FINDING_ID_CHARS, where)
        involvement = item["involvement"]
        if not isinstance(involvement, str) or involvement not in INVOLVEMENT_VALUES:
            raise ValueError(f"{where}.involvement: valor no admitido, use uno de {list(INVOLVEMENT_VALUES)}")
        if finding_id in seen:
            raise ValueError(f"{where}.finding_id: repetido ({finding_id})")
        seen.add(finding_id)
        decisions.append(RerankDecision(
            finding_id=finding_id,
            involvement=cast(Involvement, involvement),
            rationale=_required_text(item, "rationale", MAX_RATIONALE_CHARS, where),
        ))
    return tuple(decisions)


def is_protected(finding: Mapping[str, Any]) -> bool:
    """True si el hallazgo no puede perder prioridad por una decision externa."""
    return (
        finding.get("bucket") in _PROTECTED_BUCKETS
        or finding.get("classification") in _PROTECTED_CLASSIFICATIONS
        or finding.get("code") in _PROTECTED_CODES
    )


def apply_rerank_safe(
    findings: Sequence[Mapping[str, Any]], decisions: Sequence[RerankDecision],
) -> list[dict[str, Any]]:
    """Anade `rerank` y `review_priority` y reordena por prioridad, conservando el orden original dentro de cada una.

    Un hallazgo sin decision queda en `medium` con `rerank: None`. Las decisiones sobre `finding_id`
    desconocidos se ignoran; si un `finding_id` recibe varias, prevalece la de mayor prioridad.
    """
    by_id: dict[str, RerankDecision] = {}
    for decision in decisions:
        current = by_id.get(decision.finding_id)
        if current is None or _priority_rank(decision) < _priority_rank(current):
            by_id[decision.finding_id] = decision

    ranked: list[tuple[int, dict[str, Any]]] = []
    for finding in findings:
        item = copy.deepcopy(dict(finding))
        chosen = by_id.get(str(item.get("finding_id") or ""))
        priority: ReviewPriority = "medium"
        if chosen is not None:
            priority = _PRIORITY_BY_INVOLVEMENT[chosen.involvement]
        if is_protected(item):
            priority = "high"
        item["rerank"] = (
            None if chosen is None
            else {"involvement": chosen.involvement, "rationale": chosen.rationale}
        )
        item["review_priority"] = priority
        ranked.append((_PRIORITY_ORDER[priority], item))
    ranked.sort(key=lambda pair: pair[0])
    return [item for _, item in ranked]


def _priority_rank(decision: RerankDecision) -> int:
    return _PRIORITY_ORDER[_PRIORITY_BY_INVOLVEMENT[decision.involvement]]
