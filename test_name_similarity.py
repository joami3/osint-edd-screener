"""Reglas generales de name_similarity, con nombres ajenos a benchmark/name_matching_pairs.jsonl."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from edd_screener.matching import GENERIC_COMPANY_WORDS, evaluate_match_decision, name_similarity

THRESHOLD = 80.0

EQUIVALENT = [
    # transliteracion y dobles consonantes
    ("person", "Maksim Kuznetsov", "Maxim Kuznetsov"),
    ("person", "Andrey Tarasov", "Andrei Tarasov"),
    ("person", "Mikhail Belov", "Mihail Belov"),
    ("person", "Dimitri Petroff", "Dimitri Petrov"),
    ("person", "Philippe Rousseau", "Filippe Rousseau"),
    ("person", "Khaled Hassan Nasser", "Khaled Hasan Naser"),
    ("person", "Mohamed Farouk", "Muhammad Farouk"),
    # iniciales y abreviaturas
    ("person", "M. A. Torres Vega", "Miguel Angel Torres Vega"),
    ("person", "MA Torres Vega", "Miguel Angel Torres Vega"),
    ("person", "Laura E. Campos Nieto", "Laura Elena Campos Nieto"),
    ("person", "J. Romero", "Julia Romero"),
    ("person", "Fco. Romero Vidal", "Francisco Romero Vidal"),
    ("person", "Mª Romero Vidal", "María Romero Vidal"),
    ("company", "Hnos. Belmonte S.A.", "Hermanos Belmonte"),
    ("company", "Cía. Naviera Austral", "Compañía Naviera Austral S.A."),
    # compuestos, guiones y orden
    ("person", "Anne-Marie Dubois", "Annemarie Dubois"),
    ("person", "Li Xiao Ping", "Xiaoping Li"),
    ("company", "Inter-Metal Boreal", "Intermetal Boreal GmbH"),
    # letras sin descomposicion Unicode
    ("person", "Łukasz Wałęsa", "Lukasz Walesa"),
    ("company", "Weißberg Stahl GmbH", "Weissberg Stahl"),
    # nombre contenido en otro
    ("company", "Boreal", "Boreal Holdings Ltd"),
    ("company", "Naviera Austral Holdings", "Naviera Austral Group"),
    ("person", "Pablo Andrés Rey Soto", "Pablo Andrés Rey Sosa"),
]

DIFFERENT = [
    # solo comparten palabras genericas
    ("company", "Boreal Capital Partners", "Austral Capital Partners"),
    ("company", "Helios Servicios Internacionales", "Kronos Servicios Internacionales"),
    ("company", "Global Trading Solutions", "Quasar Global Trading Solutions"),
    ("company", "Investment Group", "Quasar Investment Group"),
    # un token distintivo compartido y otro que contradice
    ("company", "Quasar Capital Group", "Quasar Consulting Group"),
    ("company", "Costa Marina Pesca", "Costa Marina Turismo"),
    ("person", "Lucía Navarro Gil", "Lucía Navarro Gómez"),
    ("person", "Pedro Martín Soler", "Pedro Martínez Soler"),
    ("person", "Raúl Montes Díaz", "Raúl Montero Díaz"),
    ("person", "Raúl Rey", "Raúl Roy"),
    # particulas que no son iniciales
    ("person", "Al Mansour", "Ana López Mansour"),
    ("company", "Marlin", "Merlin"),
]


@pytest.mark.parametrize(("kind", "a", "b"), EQUIVALENT)
def test_variants_reach_the_review_threshold(kind, a, b):
    score, label = name_similarity(a, b, kind)
    assert score >= THRESHOLD and label in ("exact", "strong", "partial")


@pytest.mark.parametrize(("kind", "a", "b"), DIFFERENT)
def test_different_names_stay_below_the_threshold(kind, a, b):
    assert name_similarity(a, b, kind)[0] < THRESHOLD


@pytest.mark.parametrize(("kind", "a", "b"), EQUIVALENT + DIFFERENT)
def test_similarity_is_symmetric(kind, a, b):
    assert name_similarity(a, b, kind) == name_similarity(b, a, kind)


def test_normalised_variants_are_never_exact():
    # "exact" con la misma jurisdiccion convierte la coincidencia de una sociedad en hit duro.
    score, label = name_similarity("Hnos. Belmonte S.A.", "Hermanos Belmonte")
    decision = evaluate_match_decision(
        entity_name="Hnos. Belmonte S.A.", entry_name="Hermanos Belmonte", entity_kind="company",
        score=score, match_type=label, identifier_matched=False, entity_countries=["ES"], entry_countries=["ES"],
    )
    assert label == "strong" and decision.bucket == "manual_review"


def test_identical_generic_names_still_match():
    assert name_similarity("Global Trading Group", "GLOBAL TRADING GROUP S.L.") == (100.0, "exact")


def test_generic_words_only_apply_to_companies():
    assert "capital" in GENERIC_COMPANY_WORDS
    assert name_similarity("Rosa Capital", "Rosa Capital Mendes", "person")[0] >= THRESHOLD


def test_cases_kept_for_human_review():
    assert name_similarity("Boreal S.L.", "Boreal S.A.")[0] == 100.0
    assert name_similarity("Elena Romero Vidal", "Elena Vidal Romero", "person") == (97.0, "exact")


def test_names_do_not_repeat_the_benchmark():
    path = Path(__file__).parent / "benchmark" / "name_matching_pairs.jsonl"
    pairs = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    used = {name for pair in pairs for name in (pair["name_a"], pair["name_b"])}
    assert not used & {name for _, a, b in EQUIVALENT + DIFFERENT for name in (a, b)}
