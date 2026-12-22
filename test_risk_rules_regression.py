"""Pruebas de regresion offline para utilidades de texto, XML/CSV y reglas de riesgo."""

from __future__ import annotations

import pytest

from edd_screener.risk_rules import NEGATIVE_QUERY_TERMS, classify_risk_text
from edd_screener.text_utils import clean_text, normalize_domain, safe_url
from edd_screener.validation import parse_xml_strict, validate_ofac_sdn_csv


def categories(text: str, **flags: bool) -> set[object]:
    return {hit["category"] for hit in classify_risk_text(text, **flags)}


class TestTextUtils:
    @pytest.mark.parametrize(("raw", "expected"), [
        ("medium.com/@empresa", "medium.com"),
        ("example.com?a=1#frag", "example.com"),
        ("example.com?contacto=x@otro.com", "example.com"),
        ("https://user:clave@www.Example.com:8443/ruta", "example.com"),
        ("persona@example.com", "example.com"),
        ("https://españa.es/ruta", "xn--espaa-rta.es"),
        ("xn--espaa-rta.es", "xn--espaa-rta.es"),
        ("a..com", ""),
        ("sin-punto", ""),
        ("", ""),
    ])
    def test_normalize_domain(self, raw, expected):
        assert normalize_domain(raw) == expected

    def test_normalize_domain_length_limit(self):
        assert normalize_domain(".".join(["a" * 60] * 4 + ["es"])) != ""
        assert normalize_domain(".".join(["a" * 60] * 5)) == ""

    def test_safe_url_never_truncates(self):
        url = "https://example.com/" + "x" * 80
        assert safe_url(url) == url
        assert safe_url(url, max_chars=len(url)) == url
        assert safe_url(url, max_chars=len(url) - 1) == ""
        assert safe_url("javascript:alert(1)") == ""
        long_url = "https://example.com/" + "x" * 5000
        assert safe_url(long_url) == "" and safe_url(long_url, max_chars=0) == long_url

    def test_safe_url_encodes_markdown_and_html_delimiters(self):
        assert safe_url("https://example.com/a b(c)<d>") == "https://example.com/a%20b%28c%29%3Cd%3E"

    @pytest.mark.parametrize("max_chars", range(1, 12))
    def test_clean_text_never_exceeds_max_chars(self, max_chars):
        assert len(clean_text("abcdef ghijkl", max_chars=max_chars)) <= max_chars

    def test_clean_text_limits(self):
        assert clean_text("abcdef", max_chars=3) == "abc"
        assert clean_text("abcdef", max_chars=5) == "ab..."
        assert clean_text("abcdef", max_chars=6) == "abcdef"
        assert clean_text("a" * 900, max_chars=0) == "a" * 900


class TestValidation:
    @pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
    def test_rejects_doctype_in_wide_encodings_with_bom(self, encoding):
        payload = ("\ufeff" + '<!DOCTYPE foo [<!ENTITY xxe "bar">]><root/>').encode(encoding)
        with pytest.raises(ValueError, match="DOCTYPE/ENTITY"):
            parse_xml_strict(payload)

    def test_rejects_doctype_in_utf16_without_bom(self):
        # El pre-filtro por bytes no lo ve; lo detiene forbid_dtd.
        payload = '<?xml version="1.0" encoding="utf-16-le"?><!DOCTYPE foo><root/>'.encode("utf-16-le")
        with pytest.raises(ValueError):
            parse_xml_strict(payload)

    def test_accepts_clean_utf16_xml(self):
        assert parse_xml_strict("<root><a>ñ</a></root>".encode("utf-16")).findtext("a") == "ñ"

    def test_ofac_accepts_short_fixtures(self):
        for data in (b"1,ACME,-0-\n", b"1,ACME,-0-\n2,BETA,-0-\n", b"1,ACME,-0-\n\n\x1a\n"):
            assert validate_ofac_sdn_csv(data) == data

    def test_ofac_inspects_beyond_fifty_rows(self):
        good = b"".join(b"%d,NOMBRE,-0-\n" % i for i in range(1, 50))
        with pytest.raises(ValueError):
            validate_ofac_sdn_csv(good + b"basura\n" * 200)


class TestHardNegatives:
    @pytest.mark.parametrize("text", [
        "Programa de anti-money laundering y anti-fraud del banco",
        "The bank expands its anti money laundering and counter-terrorist financing team",
        "Política de prevención del blanqueo de capitales y lucha contra la corrupción",
        "Curso sobre prevención del blanqueo de capitales y de la financiación del terrorismo",
        "La sociedad remite información relevante a la CNMV",
        "OFAC publishes new guidance on export controls",
        "La Fiscalía y la Audiencia Nacional estrenan sede",
        "El empresario fue absuelto de blanqueo de capitales",
        "Causa archivada por la Audiencia Nacional",
        "Archivo definitivo de la investigación penal por estafa",
        "La empresa anuncia beneficios record y nueva planta solar",
    ])
    def test_no_risk_matches(self, text):
        assert classify_risk_text(text) == []

    @pytest.mark.parametrize("text", [
        "El juzgado decreta el embargo de bienes de la sociedad",
        "Embargos de bienes por impago a proveedores",
        "Orden de embargo preventivo sobre la nave",
        "La empresa refuerza su control de exportaciones",
        "Formación sobre bienes de doble uso para exportadores",
        "Analistas debaten el efecto de las sanciones internacionales",
        "Conference on export controls and dual-use goods",
    ])
    def test_broad_trade_terms_are_not_critical(self, text):
        hits = classify_risk_text(text)
        assert "sanctions_violations" not in {hit["category"] for hit in hits}
        assert all(hit["severity"] != "critical" for hit in hits)

    @pytest.mark.parametrize("text", [
        # prevencion, EN y ES de ambos lados del Atlantico
        "Banks join forces to combat fraud",
        "New task force fighting money laundering starts work",
        "Combating financial crime and combating corruption: a guide",
        "Curso de prevención del lavado de dinero y financiamiento del terrorismo",
        "Nueva norma de prevención de lavado de activos",
        "Unidad de lucha contra el lavado de dinero",
        "Jornada sobre la lucha contra el lavado de activos",
        # absoluciones en voz activa
        "Appeals court exonerates executive in bribery case",
        "Jury clears businessman of money laundering",
        "Court clears former director of all fraud charges",
        "Judge dismisses fraud charges against founder",
        "Prosecutor drops bribery charges against mayor",
        "Court of Appeals acquits banker of fraud",
        "La Audiencia absuelve al empresario de blanqueo de capitales",
        "El juez archiva la causa por estafa contra la directiva",
        "El juzgado sobresee el caso de fraude",
        # sanciones como politica exterior o cumplimiento
        "US sanctions on Iran weigh on the oil market",
        "New US sanctions against Russia: what to know",
        "OFAC sanctions compliance webinar",
        "OFAC designations explained for exporters",
        "UN extends arms embargo",
        # embargos divulgativos
        "Qué puede embargar Hacienda y qué bienes no",
        "Qué hacer si te embargan los bienes",
        "Buying seized assets at auction",
    ])
    def test_headline_hard_negatives(self, text):
        assert classify_risk_text(text) == []

    @pytest.mark.parametrize("text", [
        "Sanciones de Estados Unidos a Rusia", "Las sanciones de la ONU a Corea", "Las sanciones europeas y el gas",
    ])
    def test_macro_sanctions_are_never_critical(self, text):
        assert categories(text) == {"regulatory_enforcement"}

    def test_asset_seizure_is_insolvency_only(self):
        hits = classify_risk_text("Embargo de bienes")
        assert [(hit["category"], hit["severity"]) for hit in hits] == [("insolvency", "medium")]

    def test_fine_needs_context_within_window(self):
        filler = "for the many visitors who toured the regional headquarters on Sunday afternoon with their families"
        text = f"A fine example of craftsmanship {filler}; revenue was 10 million EUR"
        assert text.index("million") - text.index("fine") - len("fine") > 80
        assert classify_risk_text(text) == []
        assert categories(text, apply_context_window=False) == {"regulatory_enforcement"}

    @pytest.mark.parametrize("text", [
        "A fine result in EUR and USD", "A fine example of AML compliance",
    ])
    def test_removed_fine_context_terms(self, text):
        assert classify_risk_text(text) == []


class TestPositives:
    @pytest.mark.parametrize(("text", "expected"), [
        ("Sanción CNMV de 2 millones por infracción grave", {"regulatory_enforcement"}),
        ("La CNMV advierte sobre la entidad", {"regulatory_enforcement"}),
        ("Múltiples investigaciones judiciales por soborno", {"investigation", "corruption_bribery"}),
        ("Condenada por blanqueo", {"money_laundering", "investigation"}),
        ("Company fined 5 million by FCA regulator", {"regulatory_enforcement"}),
        ("Company slapped with $5 million fine by SEC regulator.", {"regulatory_enforcement"}),
        ("Trader designated by OFAC", {"sanctions_violations"}),
        ("Export control violations at the plant", {"sanctions_violations"}),
        ("Acusada de violación del embargo a un país sancionado", {"sanctions_violations"}),
        ("El grupo eludió el embargo de la UE", {"sanctions_violations"}),
        ("Embargo internacional contra la naviera", {"regulatory_enforcement"}),
        ("Sociedad sancionada bajo sanciones internacionales", {"sanctions_violations"}),
        ("Infracción de control de exportaciones", {"sanctions_violations"}),
        ("Evasión de controles de exportación con sociedades pantalla", {"sanctions_violations"}),
        ("Exportación ilegal de bienes de doble uso", {"sanctions_violations"}),
        ("Arms embargo violations by the shipping firm", {"sanctions_violations"}),
        ("Charged with illegal export of dual-use goods", {"sanctions_violations"}),
        ("SEC sues the company", {"regulatory_enforcement"}),
        ("Two arrest warrants issued", {"investigation"}),
        ("Dictan órdenes de detención", {"investigation"}),
        ("Tres accidentes laborales en un mes", {"labor_human_rights"}),
        ("Nuevos expedientes sancionadores", {"regulatory_enforcement"}),
        ("Delitos ambientales en la ría", {"environmental"}),
        ("Detenido un ex-mafia en Nápoles", {"organized_crime", "investigation"}),
        ("Red narco-terrorista", {"terrorism_financing"}),
    ])
    def test_expected_categories(self, text, expected):
        assert expected <= categories(text)

    @pytest.mark.parametrize(("text", "category", "severity"), [
        ("OFAC designates shipping network", "sanctions_violations", "critical"),
        ("OFAC designated three firms", "sanctions_violations", "critical"),
        ("OFAC sanctions a Dubai trader", "sanctions_violations", "critical"),
        ("US sanctions trading firm accused of moving oil", "sanctions_violations", "critical"),
        ("Naviera sancionada por EE.UU. por transportar crudo", "sanctions_violations", "critical"),
        ("Empresa sujeta a sanciones de la Unión Europea", "sanctions_violations", "critical"),
        ("Embargan por 1.200 millones varios bienes del grupo", "insolvency", "medium"),
        ("Subastan los bienes embargados a la constructora", "insolvency", "medium"),
        ("Raid ends with $2m in assets seized", "investigation", "medium"),
    ])
    def test_active_voice_headlines(self, text, category, severity):
        assert (category, severity) in {(hit["category"], hit["severity"]) for hit in classify_risk_text(text)}

    @pytest.mark.parametrize("text", ["Embargan los bienes de un empresario", "Subasta de bienes embargados"])
    def test_seized_property_is_never_critical(self, text):
        assert {hit["severity"] for hit in classify_risk_text(text)} == {"medium"}

    @pytest.mark.parametrize("text", [
        # la prevencion que falla o la defensa de un acusado no son prevencion
        "Ex-CEO vows to fight fraud charges in court",
        "Trader fighting fraud allegations resigns",
        "Bank failed to combat fraud, regulator finds",
        "Lender accused of failing to properly combat fraud",
        # "clears", "drops" y "dismisses" sin absolucion
        "Watchdog clears way for acquisition of lender hit by fraud",
        "Judge refuses to drop fraud charges",
        "Judge dismisses bid to drop fraud charges",
        "Prosecutor drops some fraud charges",
        "Bank drops chief executive facing fraud charges",
        # absolucion y condena en la misma frase
        "Court acquits founder, convicts finance chief of fraud",
        "El tribunal absuelve al presidente y condena al tesorero por fraude",
        "El juez absuelve a uno y declara culpable a otro de fraude",
    ])
    def test_real_risk_is_not_hidden(self, text):
        assert "fraud" in categories(text)

    def test_fined_over_prevention_failures_is_positive(self):
        assert categories("Bank fined over anti-money laundering failures") == {"regulatory_enforcement"}
        assert "money_laundering" in categories("Sancionado por no prevenir el blanqueo de capitales")

    def test_noun_acquittal_does_not_clear_a_conviction(self):
        assert "investigation" in categories("Conviction upheld after acquittal of co-defendant")

    def test_later_sentence_is_not_cleared(self):
        found = categories("Absuelto en 2019 por delito fiscal. Ahora investigado por fraude.")
        assert {"fraud", "investigation"} <= found
        assert "tax_crime" not in found

    @pytest.mark.parametrize("text", [
        "Absuelto de fraude pero condenado por blanqueo de capitales",
        "Acquitted of fraud but convicted of money laundering",
        "La Audiencia anula el sobreseimiento y reabre la causa por blanqueo",
        "La acusación recurre el archivo de la causa por blanqueo",
        "No fue absuelto de blanqueo",
    ])
    def test_partial_or_revoked_clearance_keeps_the_alert(self, text):
        assert "money_laundering" in categories(text)

    def test_preventive_mention_does_not_hide_real_offence(self):
        text = "Multa por fallos en la prevención del blanqueo; el director, detenido por blanqueo"
        assert {"regulatory_enforcement", "money_laundering", "investigation"} <= categories(text)

    def test_terms_after_500_characters_are_seen(self):
        assert "fraud" in categories("relleno " * 90 + "condenado por fraude")

    def test_unfair_dismissal_is_low(self):
        hits = classify_risk_text("Despido improcedente en la planta")
        assert [hit["severity"] for hit in hits] == ["low"]

    def test_offsets_point_to_the_term(self):
        text = "El señor Ñíguez fue condenado por malversación"
        for hit in classify_risk_text(text):
            fragment = text[int(str(hit["start"])):int(str(hit["end"]))]
            assert clean_text(fragment).lower().startswith(str(hit["keyword"])[:6])


class TestAblationAndQueryTerms:
    def test_flags_isolate_each_rule(self):
        assert categories("Unidad anti-fraud", apply_preventive=False) == {"fraud"}
        assert categories("Absuelto de estafa", apply_cleared=False) == {"fraud"}

    def test_explicit_defaults_match_implicit(self):
        for text in ("Absuelto de estafa", "Unidad anti-fraud", "Condenada por blanqueo", "fine paid to the regulator"):
            assert classify_risk_text(text) == classify_risk_text(
                text, apply_preventive=True, apply_context_window=True, apply_cleared=True,
            )

    def test_first_query_terms_cover_both_languages(self):
        first = set(NEGATIVE_QUERY_TERMS[:12])
        assert len(first) == 12 and len(NEGATIVE_QUERY_TERMS) == len(set(NEGATIVE_QUERY_TERMS))
        assert {"fraude", "corrupción", "blanqueo de capitales", "sanciones"} <= first
        assert {"fraud", "corruption", "money laundering", "sanctions"} <= first
