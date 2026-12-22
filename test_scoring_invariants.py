"""Invariantes de puntuacion: topes por bloque, fronteras de nivel y prioridad del codigo 20."""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path

import pytest

import kyb_edd as ke
from test_kyb_edd import FakeResponse, FakeSession, load_config_safe, make_client

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
COMPANY = "Construcciones Ejemplo S.L."


def screen(tmp_path: Path, *, titles: tuple[str, ...] = (), listed_as: str = "", source_down: bool = False) -> dict:
    """Criba COMPANY con GDELT simulado y, opcionalmente, una lista local que la incluye."""
    tmp_path.mkdir(exist_ok=True)
    cfg = load_config_safe()
    cfg["sources"]["news"]["gdelt"] = True
    cfg["endpoints"]["gdelt"] = "https://fake.test/gdelt"
    cfg["news"]["max_query_names_per_entity"] = 1
    if listed_as:
        path = tmp_path / "lista.csv"
        with path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows([["name", "type", "list_type"], [COMPANY, "company", listed_as]])
        cfg["sources"]["watchlists"]["local_files"] = [str(path)]
    if source_down:
        cfg["sources"]["watchlists"]["un_sc"] = True
        cfg["endpoints"]["un_sc"] = "https://fake.test/un.xml"
    articles = [
        {"title": title, "url": f"https://news.example.com/{i}", "seendate": "20261216T090000Z", "domain": "news.example.com"}
        for i, title in enumerate(titles)
    ]

    def handler(url, headers, idx):
        return {"articles": articles} if "gdelt" in url else FakeResponse(503, b"down")

    prepared = ke.prepare_entities(None, tmp_path / "out", company_override=COMPANY)
    return ke.run_screening(
        make_client(tmp_path, session=FakeSession(handler)), cfg, prepared, since_days=30, now_dt=NOW,
    )


def test_adverse_media_alone_never_reaches_critical(tmp_path):
    titles = tuple(f"{COMPANY} condenada por blanqueo de capitales, caso {i}" for i in range(30))
    entity = screen(tmp_path, titles=titles)["entities"][0]
    assert len(entity["adverse_media"]["items"]) == 30
    assert entity["risk_score"] == entity["score_breakdown"]["adverse_media"] == ke.NEWS_POINTS_CAP == 55.0
    assert entity["risk_level"] == "high"


def test_attribution_does_not_change_the_score(tmp_path):
    direct = screen(tmp_path / "a", titles=(f"{COMPANY} condenada por fraude",))["entities"][0]
    distant = screen(tmp_path / "b", titles=("Un tercero, condenado por fraude",))["entities"][0]
    levels = [e["adverse_media"]["items"][0]["attribution_confidence"] for e in (direct, distant)]
    assert levels == ["direct", "article_level"]
    assert direct["risk_score"] == distant["risk_score"] == 28.0


def test_exact_pep_is_below_exact_sanction(tmp_path):
    pep = screen(tmp_path / "pep", listed_as="pep")["entities"][0]
    sanction = screen(tmp_path / "san", listed_as="sanctions")["entities"][0]
    assert (pep["risk_score"], pep["risk_level"]) == (55.0, "high")
    assert (sanction["risk_score"], sanction["risk_level"]) == (90.0, "critical")


def test_registry_anomalies_alone_are_capped(tmp_path, monkeypatch):
    real = ke.run_registry_checks

    def with_every_anomaly(client, cfg, companies, statuses, **kwargs):
        results, findings, summary = real(client, cfg, companies, statuses, **kwargs)
        findings += [
            ke.make_raw_finding(code, "medium", "registry", code, entity=companies[0]) for code in ke.REGISTRY_PENALTIES
        ]
        return results, findings, summary

    monkeypatch.setattr(ke, "run_registry_checks", with_every_anomaly)
    entity = screen(tmp_path)["entities"][0]
    assert sum(ke.REGISTRY_PENALTIES.values()) > ke.REGISTRY_POINTS_CAP
    assert entity["risk_score"] == entity["score_breakdown"]["registry"] == ke.REGISTRY_POINTS_CAP == 40.0
    assert entity["risk_level"] != "critical"


@pytest.mark.parametrize(("score", "level"), [
    (0.0, "low"), (19.9, "low"), (20.0, "medium"), (39.9, "medium"),
    (40.0, "high"), (69.9, "high"), (70.0, "critical"), (100.0, "critical"),
])
def test_level_boundaries(score, level):
    assert ke.risk_level_from_score(score) == level


def test_undetermined_and_exit_20_prevail_over_10(tmp_path):
    screening = screen(tmp_path, titles=(f"{COMPANY} condenada por fraude",), source_down=True)
    overall = screening["overall"]
    assert overall["alert_count"] > 0 and 20.0 <= overall["risk_score"] < 40.0
    assert overall["degraded_sources"] == ["un_sc"]
    assert overall["risk_level"] == "undetermined"
    assert ke.compute_exit_code(screening) == ke.EXIT_SOURCE_DEGRADED == 20


def test_high_score_is_not_hidden_by_missing_coverage(tmp_path):
    overall = screen(tmp_path, listed_as="sanctions", source_down=True)["overall"]
    assert overall["risk_level"] == "critical" and overall["screening_complete"] is False
