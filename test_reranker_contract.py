"""Pruebas del contrato del reordenador: validacion estricta e invariantes fail-closed."""

from __future__ import annotations

import copy

import pytest

from edd_screener.reranker import (
    INVOLVEMENT_VALUES,
    MAX_RATIONALE_CHARS,
    FindingReranker,
    RerankDecision,
    apply_rerank_safe,
    validate_rerank_payload,
)


def finding(fid: str, code: str = "ADVERSE_MEDIA_HITS", classification: str = "adverse_media",
            bucket: str = "manual_review", severity: str = "high", score: float = 28.0) -> dict:
    return {"finding_id": fid, "code": code, "classification": classification, "bucket": bucket,
            "severity": severity, "score": score, "details": {"points": score}}


HARD = [
    finding("H1", "SANCTIONS_POTENTIAL_MATCH", "watchlist_match", "hard_hit", "critical", 90.0),
    finding("H2", "PEP_POTENTIAL_MATCH", "watchlist_match", "manual_review", "high", 55.0),
    finding("H3", "WATCHLIST_POTENTIAL_MATCH", "watchlist_match", "manual_review", "high", 45.0),
    finding("H4", "SCREENING_INCOMPLETE", "coverage_gap", "coverage_gap", "medium", 0.0),
]
PRESS = [finding(f"N{i}") for i in range(1, 6)]


def decision(fid: str, involvement: str) -> RerankDecision:
    return validate_rerank_payload(
        {"decisions": [{"finding_id": fid, "involvement": involvement, "rationale": "motivo"}]}
    )[0]


def test_valid_payload():
    assert decision("F001", "subject") == RerankDecision("F001", "subject", "motivo")
    assert validate_rerank_payload({"decisions": []}) == ()


VALID = {"finding_id": "F1", "involvement": "subject", "rationale": "x"}


@pytest.mark.parametrize("payload", [
    None, [], "texto", {}, {"decisions": {}}, {"decisions": [], "extra": 1},
    {"decisions": ["x"]},
    {"decisions": [{k: v for k, v in VALID.items() if k != "rationale"}]},
    {"decisions": [{**VALID, "score": 0}]},
    {"decisions": [{**VALID, "involvement": "culpable"}]},
    {"decisions": [{**VALID, "involvement": ["subject"]}]},
    {"decisions": [{**VALID, "finding_id": ""}]},
    {"decisions": [{**VALID, "finding_id": 7}]},
    {"decisions": [{**VALID, "finding_id": "F" * 65}]},
    {"decisions": [{**VALID, "rationale": "  "}]},
    {"decisions": [{**VALID, "rationale": "x" * (MAX_RATIONALE_CHARS + 1)}]},
    {"decisions": [VALID, VALID]},
])
def test_invalid_payloads_are_rejected(payload):
    with pytest.raises(ValueError):
        validate_rerank_payload(payload)


def test_priorities_and_order():
    decisions = [decision(f"N{i}", value) for i, value in enumerate(reversed(INVOLVEMENT_VALUES), start=1)]
    result = apply_rerank_safe(PRESS, decisions)
    assert [(f["finding_id"], f["review_priority"]) for f in result] == [
        ("N5", "high"), ("N4", "medium"), ("N1", "low"), ("N2", "low"), ("N3", "low"),
    ]
    assert result[0]["rerank"] == {"involvement": "subject", "rationale": "motivo"}


@pytest.mark.parametrize("involvement", INVOLVEMENT_VALUES)
def test_nothing_is_removed_or_rescored(involvement):
    findings = HARD + PRESS
    original = copy.deepcopy(findings)
    result = apply_rerank_safe(findings, [decision(f["finding_id"], involvement) for f in findings])
    assert findings == original
    stripped = [{k: v for k, v in f.items() if k not in ("rerank", "review_priority")} for f in result]
    assert sorted(stripped, key=lambda f: f["finding_id"]) == sorted(original, key=lambda f: f["finding_id"])


def test_hard_hits_are_never_demoted():
    findings = HARD + PRESS
    decisions = [decision(f["finding_id"], "unrelated") for f in HARD] + [decision("N1", "subject")]
    result = apply_rerank_safe(findings, decisions)
    assert [f["finding_id"] for f in result[:4]] == ["H1", "H2", "H3", "H4"]
    assert all(f["review_priority"] == "high" for f in result[:4])
    assert result[0]["rerank"]["involvement"] == "unrelated"


def test_missing_unknown_and_conflicting_decisions():
    decisions = [decision("NO_EXISTE", "subject"), decision("N1", "unrelated"), decision("N1", "subject")]
    result = {f["finding_id"]: f for f in apply_rerank_safe(PRESS, decisions)}
    assert len(result) == len(PRESS)
    assert result["N1"]["review_priority"] == "high"
    assert result["N2"]["review_priority"] == "medium" and result["N2"]["rerank"] is None


def test_protocol_can_be_implemented_without_dependencies():
    class Fixed:
        def rerank(self, findings):
            return [decision(str(f["finding_id"]), "counterparty") for f in findings]

    reranker: FindingReranker = Fixed()
    assert {f["review_priority"] for f in apply_rerank_safe(PRESS, reranker.rerank(PRESS))} == {"medium"}
