"""Pruebas de atribucion por proximidad y de su integracion en el flujo de noticias."""

from __future__ import annotations

import pytest

import kyb_edd as ke
from edd_screener.attribution import classify_attribution

COUNTERPARTY = "Banco X rescinde contrato con Proveedor Y por fraude"


def attribute(text: str, names: list[str], keyword: str, **kwargs: int) -> dict[str, object]:
    start = text.index(keyword)
    return classify_attribution(text, names, start, start + len(keyword), **kwargs)


@pytest.mark.parametrize(("text", "names", "keyword"), [
    ("Acme Iberia condenada por fraude", ["Acme Iberia"], "fraude"),
    ("Constructora Peñón, S.L. investigada por estafa", ["constructora penon SL", "Constructora Peñón"], "estafa"),
    ("Jose Perez Garcia, detenido por soborno", ["José Pérez García"], "soborno"),
    ("Acme S.A. fue multada por fraude", ["Acme S.A."], "fraude"),
    ("SEC sues Acme for fraud", ["Acme"], "fraud"),
])
def test_direct(text, names, keyword):
    result = attribute(text, names, keyword)
    assert result["level"] == "direct"
    assert result["same_sentence"] is True and result["third_party_cue"] is None


@pytest.mark.parametrize(("text", "name", "keyword", "cue"), [
    (COUNTERPARTY, "Banco X", "fraude", "rescinde contrato con"),
    ("Acme demandó a su distribuidor por estafa", "Acme", "estafa", "demando a"),
    ("Acme, víctima de una estafa", "Acme", "estafa", "victima"),
    ("Acme terminates contract with Beta over fraud", "Acme", "fraud", "terminates contract with"),
    ("Former employee of Acme convicted of fraud", "Acme", "fraud", "former employee"),
])
def test_ambiguous_by_third_party_cue(text, name, keyword, cue):
    result = attribute(text, [name], keyword)
    assert result["level"] == "ambiguous" and result["third_party_cue"] == cue


def test_ambiguous_when_entity_is_in_another_sentence():
    result = attribute("Acme inaugura sede. Beta, investigada por fraude", ["Acme"], "fraude")
    assert result["level"] == "ambiguous" and result["same_sentence"] is False


def test_ambiguous_when_far_within_the_same_sentence():
    text = "Acme " + "y otras empresas del sector " * 8 + "ante un caso de fraude"
    assert attribute(text, ["Acme"], "fraude")["level"] == "ambiguous"
    assert attribute(text, ["Acme"], "fraude", window_chars=400)["level"] == "direct"


def test_counterparty_named_after_the_cue_is_the_subject():
    result = attribute(COUNTERPARTY, ["Proveedor Y"], "fraude")
    assert result["level"] == "direct" and result["matched_alias"] == "Proveedor Y"


def test_article_level():
    assert attribute(COUNTERPARTY, ["Otra Sociedad"], "fraude") == {
        "level": "article_level", "matched_alias": None, "same_sentence": False,
        "distance_chars": None, "third_party_cue": None,
    }
    far = "Acme abre oficina. " + "Texto intermedio sin interes. " * 8 + "Un vecino, detenido por fraude"
    assert attribute(far, ["Acme"], "fraude")["level"] == "article_level"


def test_short_and_empty_aliases_are_ignored():
    result = attribute("AB condenada por fraude", ["AB", "", "  ", "A.B.", "--"], "fraude")
    assert result["level"] == "article_level" and result["matched_alias"] is None


def test_alias_matches_whole_words_only():
    assert attribute("Acmeology condenada por fraude", ["Acme"], "fraude")["matched_alias"] is None


@pytest.mark.parametrize(("start", "end"), [(-50, -1), (500, 900), (10, 10), (20, 5), (-10, 0)])
def test_unusable_offsets_do_not_raise(start, end):
    assert classify_attribution(COUNTERPARTY, ["Banco X"], start, end)["level"] == "article_level"


def test_partially_out_of_range_offsets_are_clamped():
    assert classify_attribution(COUNTERPARTY, ["Banco X"], 46, 9999)["matched_alias"] == "Banco X"
    assert classify_attribution("", ["Banco X"], 0, 5)["level"] == "article_level"


class TestNewsIntegration:
    ENTITY = {"entity_id": "C01", "kind": "company", "name": "Construcciones Ejemplo S.L.", "aliases": []}

    def _hit(self, title: str, snippet: str = "") -> dict:
        return ke.classify_news_hit({"title": title, "snippet": snippet, "url": "https://news.example.com/a"}, self.ENTITY)

    def test_fields_are_added_without_changing_severity(self):
        direct = self._hit("Construcciones Ejemplo condenada por blanqueo de capitales")
        other = self._hit("Un tercero, condenado por blanqueo de capitales")
        assert direct["attribution_confidence"] == direct["attribution_detail"]["level"] == "direct"
        assert other["attribution_confidence"] == "article_level"
        assert direct["severity"] == other["severity"] == "critical"

    def test_headline_and_snippet_are_separate_sentences(self):
        hit = self._hit("Construcciones Ejemplo condenada por blanqueo", "Otro empresario fue absuelto")
        assert hit["severity"] == "critical"

    def test_unclassified_item_has_no_alert_to_attribute(self):
        hit = self._hit("Construcciones Ejemplo abre oficina")
        assert hit["attribution_confidence"] == "article_level"
        assert hit["attribution_detail"]["alert_keyword"] is None
