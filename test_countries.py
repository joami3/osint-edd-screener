"""Normalizacion de paises y su efecto en coincidencias, jurisdicciones y fichas."""

from __future__ import annotations

import json
from collections import Counter

import pytest

import kyb_edd as ke
from edd_screener.countries import COUNTRY_NAMES, _country_key, country_code
from edd_screener.matching import evaluate_match_decision
from edd_screener.sources.jurisdictions import match_entity_jurisdictions
from test_phase3_regression import read_json, run_cli


@pytest.mark.parametrize(("value", "code"), [
    ("ES", "ES"), ("es", "ES"), ("ESP", "ES"), ("Spain", "ES"), ("SPAIN", "ES"), ("España", "ES"),
    ("Iran", "IR"), ("Iran (Islamic Republic of)", "IR"), ("Iran, Islamic Republic of", "IR"),
    ("Russian Federation", "RU"), ("Rusia", "RU"), ("Korea, North", "KP"),
    ("Democratic People's Republic of Korea", "KP"), ("Democratic People\u2019s Republic of Korea", "KP"),
    ("Republic of Korea", "KR"), ("Syrian Arab Republic", "SY"), ("Burma", "MM"), ("Türkiye", "TR"),
    ("United States of America", "US"), ("EE.UU.", "US"), ("The Netherlands", "NL"), ("Côte d'Ivoire", "CI"),
    ("Congo, Democratic Republic of the", "CD"), ("British Virgin Islands", "VG"), ("UK", "GB"), ("EL", "GR"),
])
def test_recognised_countries(value, code):
    assert country_code(value) == code


@pytest.mark.parametrize("value", ["", None, "ZZ", "Atlantis", "Congo", "Korea", "Virgin Islands", "Undetermined"])
def test_unknown_or_ambiguous_countries(value):
    assert country_code(value) == ""


def test_table_is_consistent():
    counts = Counter(name for names in COUNTRY_NAMES.values() for name in names)
    assert [name for name, count in counts.items() if count > 1] == []
    assert all(name == _country_key(name) for name in counts)
    assert all(country_code(name) == code for code, names in COUNTRY_NAMES.items() for name in names)
    assert len(COUNTRY_NAMES) == 250 and country_code("AND") == "AD"


def decide(entity: list[str], entry: list[str]):
    return evaluate_match_decision(
        entity_name="Naviera Austral", entry_name="NAVIERA AUSTRAL", entity_kind="company", score=100.0,
        match_type="exact", identifier_matched=False, entity_countries=entity, entry_countries=entry,
    )


@pytest.mark.parametrize(("entity", "entry", "bucket", "reason"), [
    (["ES"], ["Spain", "Cuba"], "hard_hit", "JURISDICTION_MATCH"),
    (["IR"], ["Iran (Islamic Republic of)"], "hard_hit", "JURISDICTION_MATCH"),
    (["ES"], ["Panama"], "manual_review", "JURISDICTION_MISMATCH"),
    # un pais sin reconocer puede ser el mismo: no hay contradiccion
    (["ES"], ["Undetermined"], "manual_review", "NAME_MATCH_NO_JURISDICTION"),
    (["ES"], ["Panama", "Undetermined"], "manual_review", "NAME_MATCH_NO_JURISDICTION"),
    (["ZZ"], ["Spain"], "manual_review", "NAME_MATCH_NO_JURISDICTION"),
    ([], ["Spain"], "manual_review", "NAME_MATCH_NO_JURISDICTION"),
    (["Atlantis"], ["ATLANTIS"], "hard_hit", "JURISDICTION_MATCH"),
])
def test_match_decision(entity, entry, bucket, reason):
    decision = decide(entity, entry)
    assert decision.bucket == bucket and reason in decision.reason_codes


def test_jurisdiction_records_match_by_code_or_name():
    records = [{"code": "", "name": "Iran"}, {"code": "KP", "name": ""}, {"code": "", "name": "Myanmar"}]
    assert match_entity_jurisdictions(["IR"], records) == [records[0]]
    assert match_entity_jurisdictions(["Corea del Norte"], records) == [records[1]]
    assert match_entity_jurisdictions(["ES"], records) == []


@pytest.mark.parametrize(("raw", "stored", "noted"), [
    ("Spain", "ES", False), ("españa", "ES", False), ("pt", "PT", False),
    ("EL", "EL", False),  # prefijo de IVA griego: VIES lo necesita sin convertir
    ("Atlantis", "", True), ("ZZ", "ZZ", True), ("", "", False),
])
def test_country_in_the_input_file(tmp_path, raw, stored, noted):
    path = tmp_path / "ficha.json"
    path.write_text(json.dumps({"nombre": "Naviera Austral S.L.", "country": raw}), encoding="utf-8")
    company = ke.prepare_entities(path, tmp_path)["companies"][0]
    assert company["country"] == stored
    assert any("País no reconocido" in note for note in company["notes"]) is noted


def test_same_name_and_country_is_a_hard_hit_end_to_end(tmp_path, monkeypatch):
    ficha = tmp_path / "ficha.json"
    ficha.write_text(json.dumps({"nombre": "Acme Sanctions S.L.", "country": "ES"}), encoding="utf-8")
    code, out = run_cli(tmp_path, monkeypatch, input_file=ficha)
    report = read_json(out / "edd_report.json")
    finding = next(f for f in report["findings"] if f["code"] == "SANCTIONS_POTENTIAL_MATCH")
    assert code == 10 and finding["bucket"] == "hard_hit"
    assert finding["reason_codes"] == ["EXACT_NAME", "JURISDICTION_MATCH"]
    assert finding["details"]["points"] == 90.0 and report["overall"]["hard_hits_count"] == 1
    assert "**Hits duros:** 1" in (out / "edd_report.md").read_text(encoding="utf-8")
