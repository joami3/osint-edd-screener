"""Pruebas de examples/: ficheros presentes y resumen publicable sin datos de mas."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

import kyb_edd as ke
from test_phase3_regression import run_cli

EXAMPLES = Path(__file__).resolve().parent / "examples"
_spec = importlib.util.spec_from_file_location("run_examples", EXAMPLES / "run_examples.py")
assert _spec is not None and _spec.loader is not None
run_examples = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_examples)


@pytest.mark.parametrize("case", list(run_examples.CASES))
def test_every_case_has_a_usable_input(case, tmp_path):
    prepared = ke.prepare_entities(EXAMPLES / case / "ficha.json", tmp_path)
    assert len(prepared["companies"]) == 1 and prepared["persons"] == []


def test_degraded_case_ships_its_own_config():
    # Un nombre excluido por .gitignore (config.json) dejaria el caso sin efecto en un clon.
    config = json.loads((EXAMPLES / "03_degraded_exit20" / "edd_config.json").read_text(encoding="utf-8"))
    assert config["endpoints"]["un_sc"].split("/")[2].endswith(".invalid")


def test_summary_keeps_the_evidence_and_drops_the_rest(tmp_path, monkeypatch):
    titles = ("Acme Sanctions, titular secreto sobre Fulano de Tal condenado por fraude",)
    code, out = run_cli(tmp_path, monkeypatch, company="Acme Sanctions S.L.", titles=titles)
    summary = run_examples.build_summary("caso", out, "tiempo")
    assert code == 10
    assert "ACME SANCTIONS SL" in summary and "| ofac_sdn | ok |" in summary
    assert "titulares omitidos" in summary
    for leaked in ("Fulano", "titular secreto", "news.example.com", str(tmp_path)):
        assert leaked not in summary
