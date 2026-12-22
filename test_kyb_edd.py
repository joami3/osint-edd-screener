"""Suite de pruebas para kyb_edd.py (determinista, sin red).

Cubre utilidades de texto/URL/fechas, similitud de nombres, clasificacion de riesgo,
parsers de listas (OFAC/UN/UK/EU/locales), feeds, HttpClient (cache/TTL/reintentos/
throttle/offline), registro (GLEIF/VIES), OpenSanctions, noticias, extraccion de
entidades, cribado, informes, CLI y codigos de salida.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree.ElementTree import ParseError

import pytest

import kyb_edd as ke

try:
    import kyb_preprocess as kp  # type: ignore[import-not-found]
except ImportError:
    kp = None


# ---------------------------------------------------------------------------
# Dobles de prueba HTTP
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int = 200, content: bytes | str = b"", headers: dict | None = None) -> None:
        self.status_code = status_code
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.content = content
        self.headers = dict(headers or {})
        self.closed = False

    def iter_content(self, chunk_size: int = 65536):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]

    def close(self) -> None:
        self.closed = True


class FakeSession:
    """Sesion falsa: el handler recibe (url, headers, indice_llamada)."""

    def __init__(self, handler=None) -> None:
        self.headers: dict = {}
        self.calls: list[dict] = []
        self.handler = handler
        self.closed = False

    def get(self, url, headers=None, timeout=None, stream=None):
        idx = len(self.calls)
        self.calls.append({"url": url, "headers": dict(headers or {}), "timeout": timeout, "stream": stream})
        if self.handler is None:
            raise AssertionError(f"peticion HTTP inesperada: {url}")
        result = self.handler(url, dict(headers or {}), idx)
        if isinstance(result, list):
            result = result.pop(0)
        if isinstance(result, BaseException):
            raise result
        if isinstance(result, FakeResponse):
            return result
        if isinstance(result, (dict, list)):
            return FakeResponse(200, json.dumps(result, ensure_ascii=False).encode("utf-8"), {"Content-Type": "application/json"})
        if isinstance(result, bytes):
            return FakeResponse(200, result)
        if isinstance(result, str):
            return FakeResponse(200, result)
        if isinstance(result, tuple):
            return FakeResponse(*result)
        raise AssertionError(f"respuesta de handler no soportada: {result!r}")

    def close(self) -> None:
        self.closed = True


def make_clock(start: float = 1_700_000_000.0):
    state = {"now": float(start)}

    def now() -> float:
        return state["now"]

    def monotonic() -> float:
        return state["now"]

    return state, now, monotonic


def make_client(tmp_path: Path, session=None, **kwargs) -> ke.HttpClient:
    defaults = {
        "timeout": 5.0, "retries": 0, "cache_ttl_hours": 12.0, "contact": "edd@example.org",
    }
    defaults.update(kwargs)
    return ke.HttpClient(tmp_path / "cache", session=session, **defaults)


# ---------------------------------------------------------------------------
# Fixtures de datos
# ---------------------------------------------------------------------------

def _csv_bytes(rows: list[list[str]]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for r in rows:
        w.writerow(r)
    return buf.getvalue().encode("utf-8")


SDN_CSV = _csv_bytes([
    ["1001", "ACME SANCTIONS SL", "-0-", "[CUBA];[RUSSIA-EO14024]", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "Sociedad sancionada"],
    ["1002", "IVAN PETROV", "individual", "[RUSSIA-EO14024]", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "DOB 01 Jan 1960"],
    ["1002", "IVAN PETROV DUP", "individual", "[RUSSIA-EO14024]", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "-0-", "fila duplicada"],
    ["1003", "MV TEST VESSEL", "vessel", "[IRAN]", "-0-", "-0-", "-0-", "-0-", "-0-", "Panama", "Owner Corp", "IMO 1234567"],
    ["no-num", "IGNORADA", "-0-", "[CUBA]", "", "", "", "", "", "", "", ""],
    ["1004", "SHORT ROW", "-0-"],
])
ALT_CSV = _csv_bytes([
    ["1001", "1", "a.k.a.", "ACME ALTERNATIVA", ""],
    ["1001", "2", "f.k.a.", "ACME ANTIGUA", ""],
    ["1001", "3", "otra cosa", "NO ES ALIAS", ""],
    ["1002", "1", "n.k.a.", "IVAN PETROFF", ""],
    ["9999", "1", "a.k.a.", "DESCONOCIDA", ""],
])
ADD_CSV = _csv_bytes([
    ["1001", "1", "Calle Mayor 1", "Madrid", "Spain", ""],
    ["1001", "2", "Av. Test 5", "La Habana", "Cuba", ""],
    ["9999", "1", "Sin entidad", "X", "Y", ""],
])

UN_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST xmlns="http://www.un.org/scsanctions">
  <INDIVIDUALS>
    <INDIVIDUAL>
      <DATAID>UN1</DATAID>
      <FIRST_NAME>MOHAMMAD</FIRST_NAME><SECOND_NAME>HASSAN</SECOND_NAME><THIRD_NAME>AKHUND</THIRD_NAME>
      <UN_LIST_TYPE>1988</UN_LIST_TYPE>
      <REFERENCE_NUMBER>AFi.001</REFERENCE_NUMBER>
      <NATIONALITY><VALUE>Afghanistan</VALUE></NATIONALITY>
      <INDIVIDUAL_DATE_OF_BIRTH><TYPE_OF_DATE>EXACT</TYPE_OF_DATE><DATE>1957-01-01</DATE></INDIVIDUAL_DATE_OF_BIRTH>
      <INDIVIDUAL_DATE_OF_BIRTH><YEAR>1956</YEAR></INDIVIDUAL_DATE_OF_BIRTH>
      <INDIVIDUAL_ALIAS><QUALITY>Good</QUALITY><ALIAS_NAME>MULLAH HASSAN</ALIAS_NAME></INDIVIDUAL_ALIAS>
      <INDIVIDUAL_DOCUMENT><TYPE_OF_DOCUMENT>Passport</TYPE_OF_DOCUMENT><NUMBER>P04581926</NUMBER></INDIVIDUAL_DOCUMENT>
      <INDIVIDUAL_ADDRESS><COUNTRY>Afghanistan</COUNTRY><CITY>Kandahar</CITY></INDIVIDUAL_ADDRESS>
      <COMMENTS1>Comentario de prueba</COMMENTS1>
    </INDIVIDUAL>
    <INDIVIDUAL><FIRST_NAME></FIRST_NAME></INDIVIDUAL>
  </INDIVIDUALS>
  <ENTITIES>
    <ENTITY>
      <DATAID>UN2</DATAID>
      <FIRST_NAME>HAQQANI NETWORK</FIRST_NAME>
      <UN_LIST_TYPE>1988</UN_LIST_TYPE>
      <REFERENCE_NUMBER>AFi.002</REFERENCE_NUMBER>
      <ENTITY_ALIAS><ALIAS_NAME>HQN</ALIAS_NAME></ENTITY_ALIAS>
      <ENTITY_ADDRESS><COUNTRY>Afghanistan</COUNTRY></ENTITY_ADDRESS>
      <COMMENTS1>Entidad de prueba</COMMENTS1>
    </ENTITY>
  </ENTITIES>
</CONSOLIDATED_LIST>
"""

UK_HEADER = [
    "Unique ID", "Name type", "Name 1", "Name 2", "Name 3", "Name 4", "Name 5", "Name 6",
    "Designation Type", "Type of entity", "D.O.B", "Nationality(/ies)", "Country of birth",
    "Position", "Passport number", "National Identifier number", "Business registration number (s)",
    "IMO number", "Regime Name", "Other Information", "UK Statement of Reasons",
    "Address Line 1", "Address Line 2", "Address Line 3", "Address Line 4", "Address Line 5", "Address Line 6",
    "Address Country", "UN Reference Number",
]


def _uk_row(**values: str) -> list[str]:
    return [values.get(col, "") for col in UK_HEADER]


UK_ROWS = [
    ["Last Updated", "2026-12-01"],
    UK_HEADER,
    _uk_row(**{"Unique ID": "AFG0006", "Name type": "Primary name", "Name 1": "MOHAMMAD", "Name 2": "HASSAN",
               "Name 6": "AKHUND", "Designation Type": "Individual", "D.O.B": "01/01/1957; xx/xx/1956",
               "Nationality(/ies)": "Afghanistan", "Passport number": "P04581926", "Position": "Lider",
               "Regime Name": "AFGHANISTAN", "Other Information": "Remarks UK", "Address Line 1": "Kandahar",
               "Address Country": "Afghanistan", "UN Reference Number": "AFi.001"}),
    _uk_row(**{"Unique ID": "AFG0006", "Name type": "Primary name", "Name 1": "MOHAMMAD", "Name 2": "HASSAN",
               "Name 6": "AKHUND", "Designation Type": "Individual"}),
    _uk_row(**{"Unique ID": "AFG0006", "Name type": "Primary name variation", "Name 1": "MOHAMMAD", "Name 2": "H.",
               "Name 6": "AKHUND", "Designation Type": "Individual"}),
    _uk_row(**{"Unique ID": "AFG0006", "Name type": "Alias", "Name 1": "MULLAH", "Name 6": "HASSAN",
               "Designation Type": "Individual"}),
    _uk_row(**{"Unique ID": "ENT0001", "Name type": "Primary name", "Name 6": "HAQQANI NETWORK",
               "Designation Type": "Entity", "Type of entity": "Other", "Business registration number (s)": "REG-12345",
               "Regime Name": "AFGHANISTAN", "Address Line 1": "Somewhere", "Address Country": "Afghanistan"}),
    _uk_row(**{"Unique ID": "SHIP0001", "Name type": "Primary name", "Name 6": "MV TEST VESSEL",
               "Designation Type": "Ship", "IMO number": "IMO 7654321", "Regime Name": "IRAN"}),
]


def _uk_csv_bytes() -> bytes:
    return _csv_bytes(UK_ROWS)


EU_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<export xmlns="http://eu.europa.eu/fsf">
  <sanctionEntity logicalId="EU1" euReferenceNumber="EU.001">
    <subjectType code="person"/>
    <regulation number="2014/269" programme="UKR"/>
    <nameAlias wholeName="IVAN PETROV" strong="true"/>
    <nameAlias wholeName="IVAN PETROFF" strong="false"/>
    <birthDate birthday="1960-02-03"/>
    <citizenship countryDescription="Russia"/>
    <identification typeDescription="Passport" number="AB123456"/>
    <address countryDescription="Russia"/>
    <remark>Incluido en lista UE</remark>
  </sanctionEntity>
  <sanctionEntity logicalId="EU2" euReferenceNumber="EU.002">
    <subjectType code="enterprise"/>
    <regulation number="2022/1"/>
    <nameAlias wholeName="EVIL CORP" strong="true"/>
  </sanctionEntity>
  <sanctionEntity logicalId="EU3" euReferenceNumber="EU.003">
    <subjectType code="enterprise"/>
  </sanctionEntity>
</export>
"""

RSS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Noticias Test</title>
<item>
  <title>Juan Perez Garcia imputado por fraude</title>
  <link>https://news.example.com/juan-1?utm_source=rss</link>
  <description><![CDATA[<p>Texto sobre <b>blanqueo de capitales</b> y <script>alert(1)</script></p>]]></description>
  <pubDate>Wed, 16 Dec 2026 10:00:00 GMT</pubDate>
  <source url="https://origin.example.com">Origen</source>
</item>
<item>
  <title>Noticia sin enlace</title>
</item>
<item>
  <title>Otra noticia</title>
  <link>javascript:alert(1)</link>
</item>
</channel></rss>
"""

ATOM_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Atom Test</title>
  <entry>
    <title>Construcciones Ejemplo S.L. acusada de fraude fiscal</title>
    <link rel="alternate" href="https://atom.example.com/a1"/>
    <link rel="self" href="https://atom.example.com/self"/>
    <summary>Resumen de prueba</summary>
    <published>2026-12-15T09:00:00Z</published>
  </entry>
  <entry>
    <title>Entrada con link de texto</title>
    <link>https://atom.example.com/a2</link>
    <updated>2026-12-14T09:00:00Z</updated>
  </entry>
</feed>
"""

GDELT_JSON = json.dumps({
    "articles": [
        {"title": "Juan Perez Garcia imputado por blanqueo de capitales", "url": "https://news.example.com/juan-1",
         "seendate": "20261215T101010Z", "domain": "news.example.com", "language": "Spanish", "sourcecountry": "Spain"},
        {"title": "Sin URL", "url": "", "seendate": "20261215T101010Z"},
        {"title": "", "url": "https://news.example.com/empty"},
    ]
}).encode("utf-8")

GLEIF_LEI = "959800YEZQBZNN7WVG77"
GLEIF_RECORD = {
    "type": "lei-records", "id": GLEIF_LEI,
    "attributes": {
        "lei": GLEIF_LEI,
        "entity": {
            "legalName": {"name": "CONSTRUCCIONES EJEMPLO SL", "language": "es"},
            "otherNames": [{"name": "CONSTRUCCIONES EJEMPLO, S.L."}],
            "status": "ACTIVE",
            "jurisdiction": "ES",
            "legalForm": {"id": "SE"},
            "registeredAs": "B12345674",
            "legalAddress": {"addressLines": ["Calle Mayor 1"], "city": "Madrid", "country": "ES"},
        },
        "registration": {"status": "ISSUED", "lastUpdateDate": "2026-01-01T00:00:00Z",
                         "otherValidationAuthorities": [{"validatedAs": "B12345674"}]},
    },
}


def make_bundle(redacted: bool = False) -> dict:
    return {
        "analysis_version": "kyb_analysis/test",
        "integrity": {"manifest_pipeline": "kyb_preprocess/test", "redacted_pii_output": redacted},
        "source_preprocess": {"pipeline": "kyb_preprocess/test"},
        "documents": [{"doc_id": "D01", "source_file": "ficha.txt", "document_type": "ficha"}],
        "findings": [{"code": "TEST_FINDING"}],
        "entities": {
            "companies": [
                {
                    "entity_id": "company:c1", "key": "construcciones ejemplo",
                    "name": "Construcciones Ejemplo S.L.", "aliases": ["Construcciones Ejemplo"],
                    "identifiers": [{"type": "cif", "value": "B12345674"}],
                    "identifier_values": [{"type": "cif", "value": "B12345674"}],
                    "source_files": ["ficha.txt"], "documents": ["D01"],
                },
                {
                    "entity_id": "company:c2", "key": "inversiones beta",
                    "name": "Inversiones Beta S.A.", "aliases": [],
                    "source_files": ["ficha.txt"],
                },
            ],
            "persons": [
                {
                    "entity_id": "person:p1", "key": "juan perez garcia",
                    "primary_name": "Juan Perez Garcia", "names": ["Juan Perez Garcia", "J. Perez"],
                    "roles": [{"type": "OWNS", "counterparty_company_label": "Construcciones Ejemplo S.L.", "percentage": 60.0}],
                    "source_files": ["ficha.txt"],
                },
                {
                    "entity_id": "person:p2", "key": "maria lopez ruiz",
                    "primary_name": "Maria Lopez Ruiz", "names": ["Maria Lopez Ruiz"],
                    "roles": [{"type": "DIRECTOR", "counterparty_company_label": "Construcciones Ejemplo S.L.", "percentage": None}],
                    "source_files": ["ficha.txt"],
                },
            ],
            "identifiers": [
                {"identifier_id": "id1", "type": "cif", "value": "B12345674", "linked_companies": ["company:c1"],
                 "documents": ["D01"], "source_files": ["ficha.txt"]},
            ],
            "ownership": {"targets": []},
        },
    }


def prepare_from_bundle(bundle: dict) -> dict:
    extracted = ke.extract_entities_from_bundle(bundle)
    companies, tc = ke._merge_entity_records(extracted["companies"], [], "company", 25, "C")
    persons, tp = ke._merge_entity_records(extracted["persons"], [], "person", 50, "P")
    return {
        "companies": companies, "persons": persons, "all_entities": companies + persons,
        "bundle_info": ke.summarize_bundle(bundle), "pipeline": {"mode": "analysis_bundle_file", "staged_input": False},
        "warnings": [], "truncated": {"companies": tc, "persons": tp},
    }


# ---------------------------------------------------------------------------
# Utilidades de texto, URL, fechas y JSON
# ---------------------------------------------------------------------------

class TestTextUtils:
    def test_fold_and_clean_text(self):
        assert ke.fold_text("María López") == "maria lopez"
        assert ke.clean_text("  hola\n\tmundo\x00\x01  ") == "hola mundo"
        assert ke.clean_text("abcde", 4) == "abc…"
        assert ke.clean_text(None) == ""
        assert ke.clean_text("á", 1) == "á"

    def test_md_helpers(self):
        assert ke.md_cell("a|b") == "a\\|b"
        escaped = ke.md_escape("[x](y) *a* `b` <tag> \\")
        for ch in ("\\[", "\\]", "\\*", "\\`", "\\<", "\\\\"):
            assert ch in escaped
        assert ke.md_escape(None) == ""

    def test_strip_html(self):
        raw = "<p>Hola <b>mundo</b></p><script>alert(1)</script><style>body{}</style> &amp; más"
        out = ke.strip_html(raw)
        assert "Hola" in out and "mundo" in out and "& más" in out
        assert "alert" not in out and "body" not in out
        assert ke.strip_html(None) == ""
        assert len(ke.strip_html("x" * 100, 10)) == 10

    @pytest.mark.parametrize("url,expected", [
        ("https://example.com/a", True), ("http://example.com", True),
        ("javascript:alert(1)", False), ("ftp://example.com/a", False),
        ("/relativa", False), ("", False), (None, False), ("http://", False),
    ])
    def test_is_http_url(self, url, expected):
        assert ke.is_http_url(url) is expected

    def test_safe_url(self):
        assert ke.safe_url("https://example.com/a b(c)") == "https://example.com/a%20b%28c%29"
        assert ke.safe_url("javascript:alert(1)") == ""
        # Una URL que supera el limite se descarta: recortada llevaria a otro sitio.
        assert ke.safe_url("https://example.com/x", 12) == ""
        assert ke.safe_url("https://example.com/x", 21) == "https://example.com/x"

    def test_canonicalize_url(self):
        a = ke.canonicalize_url("HTTPS://WWW.Example.com:443/path/?b=2&utm_source=x&a=1&fbclid=z#frag")
        assert a == "https://example.com/path/?a=1&b=2"
        assert ke.canonicalize_url("http://example.com:80") == "http://example.com/"
        assert ke.canonicalize_url("http://example.com:8080/x") == "http://example.com:8080/x"
        assert ke.canonicalize_url("notaurl") == ""
        assert ke.canonicalize_url("https://example.com/x?gclid=1&ref=r") == "https://example.com/x"

    @pytest.mark.parametrize("raw,expected", [
        ("20260315T123000Z", datetime(2026, 3, 15, 12, 30, tzinfo=UTC)),
        ("2026-03-15T12:30:00Z", datetime(2026, 3, 15, 12, 30, tzinfo=UTC)),
        ("2026-03-15T14:30:00+02:00", datetime(2026, 3, 15, 12, 30, tzinfo=UTC)),
        ("2026-03-15", datetime(2026, 3, 15, tzinfo=UTC)),
        ("15/03/2026", datetime(2026, 3, 15, tzinfo=UTC)),
        ("15-03-2026", datetime(2026, 3, 15, tzinfo=UTC)),
        (1773577800, datetime(2026, 3, 15, 12, 30, tzinfo=UTC)),
    ])
    def test_parse_utc_datetime(self, raw, expected):
        assert ke.parse_utc_datetime(raw) == expected

    def test_parse_utc_datetime_invalid_and_naive(self):
        assert ke.parse_utc_datetime(None) is None
        assert ke.parse_utc_datetime("no es fecha") is None
        naive = ke.parse_utc_datetime(datetime(2026, 3, 15, 12, 30))
        assert naive == datetime(2026, 3, 15, 12, 30, tzinfo=UTC)
        rfc = ke.parse_utc_datetime("Sun, 15 Mar 2026 12:30:00 +0100")
        assert rfc == datetime(2026, 3, 15, 11, 30, tzinfo=UTC)

    def test_sanitize_json_value(self):
        value = {"a": float("nan"), "b": [float("inf"), (1, 2)], "c": Path("x/y"),
                 "d": datetime(2026, 1, 1, tzinfo=UTC), "e": object()}
        out = ke.sanitize_json_value(value)
        assert out["a"] is None and out["b"][0] is None and out["b"][1] == [1, 2]
        assert out["c"] in ("x\\y", "x/y")
        assert out["d"] == "2026-01-01T00:00:00Z"
        assert isinstance(out["e"], str)
        # El JSON resultante es estricto (sin NaN/Infinity).
        json.dumps(out, allow_nan=False)

    def test_hash_and_iso(self):
        assert ke.sha256_text("abc") == hashlib.sha256(b"abc").hexdigest()
        assert ke.sha256_bytes(b"abc") == hashlib.sha256(b"abc").hexdigest()
        assert ke.iso_utc(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02T03:04:05Z"
        assert "boom" in ke.safe_error(RuntimeError("boom"))


# ---------------------------------------------------------------------------
# Similitud de nombres, query builders
# ---------------------------------------------------------------------------

class TestNameMatching:
    @pytest.mark.parametrize("a,b,kind,min_score,max_score", [
        ("María López Ruiz", "MARIA LOPEZ RUIZ", "person", 100.0, 100.0),
        ("Juan Perez Garcia", "Juan Perez", "person", 80.0, 95.0),
        ("J. Perez", "Juan Perez", "person", 85.0, 95.0),
        ("Construcciones Ejemplo S.L.", "Construcciones Ejemplo SL", "company", 100.0, 100.0),
        ("Inversiones Beta S.A.", "Beta Inversiones SA", "company", 95.0, 100.0),
    ])
    def test_high_similarity(self, a, b, kind, min_score, max_score):
        score, _label = ke.name_similarity(a, b, kind)
        assert min_score <= score <= max_score

    def test_partial_and_none(self):
        score, label = ke.name_similarity("Juan Perez Garcia", "Pedro Juan Perez", "person")
        assert 60.0 <= score < 88.0 and label in ("partial", "none")
        score, label = ke.name_similarity("A", "B", "person")
        assert score == 0.0 and label == "none"
        score, _ = ke.name_similarity("", "ACME", "company")
        assert score == 0.0

    def test_clean_company_suffix_and_tokens(self):
        assert ke.clean_company_suffix("Construcciones Ejemplo S.L.U.") == "Construcciones Ejemplo"
        assert ke.clean_company_suffix("Sociedad Limitada Nueva Empresa") != ""
        assert ke.clean_company_suffix("de") == "de"
        assert ke.name_tokens("Construcciones Ejemplo S.L.", "company") == ["construcciones", "ejemplo"]
        assert ke.name_tokens("Construcciones Ejemplo S.L.", "person") == ["construcciones", "ejemplo", "sl"]
        assert ke.name_tokens("The Bank of Spain", "company") == ["bank", "spain"]
        assert ke.name_tokens("   ", "company") == []

    def test_build_negative_query(self):
        q = ke.build_negative_query('ACME "SL" S.A.', max_terms=3)
        assert q.startswith('"ACME SL S.A." (')
        assert q.count(" OR ") == 2
        assert "fraude" in q
        assert ke.build_negative_query("   ") == ""
        full = ke.build_negative_query("ACME", max_terms=100)
        assert '"blanqueo de capitales"' in full

    def test_build_negative_query_respects_provider_limits(self):
        # NewsAPI limita `q` a 500 caracteres y GDELT rechaza consultas/URLs demasiado largas.
        for term in ("Construcciones Ejemplo S.L.", "ACME", "Sociedad " + "Muy Larga " * 12, "INVERSIONES BETA S.A."):
            q = ke.build_negative_query(term, max_terms=100)
            assert len(q) <= 500, (term, len(q))
            assert len(urllib.parse.quote(q, safe="")) <= 850, (term, len(q))
            assert " OR " in q
        bounded = ke.build_negative_query("Construcciones Ejemplo S.L.", max_terms=40)
        assert "fraude" in bounded and "corruption" in bounded
        # Con un limite de terminos muy bajo solo se incluyen los primeros.
        small = ke.build_negative_query("ACME", max_terms=2)
        assert small == '"ACME" (fraude OR estafa)'
        # Un nombre extremadamente largo no debe romper la construccion ni superar el tope.
        long_term = ke.build_negative_query("X" * 300, max_terms=40)
        assert long_term.startswith('"') and " OR " not in long_term or len(long_term) <= 500

    def test_build_entity_query_names(self):
        company = {"kind": "company", "name": "Construcciones Ejemplo S.L.",
                   "aliases": ["CE SL", "Construcciones Ejemplo"], "names": []}
        names = ke.build_entity_query_names(company, 2)
        assert names[0] == "Construcciones Ejemplo"
        assert len(names) == 2 and len(set(n.casefold() for n in names)) == 2
        person = {"kind": "person", "name": "Juan Perez Garcia", "aliases": ["Juan Pérez García", "J. Perez"], "names": []}
        pnames = ke.build_entity_query_names(person, 2)
        assert pnames[0] == "Juan Perez Garcia"
        assert "Juan Pérez García" in pnames[1] or "J. Perez" in pnames[1]

    def test_build_query_plan(self):
        cfg = ke.load_config(None)
        cfg["news"]["max_query_names_per_entity"] = 1
        entities = [{"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": ["Other"]}]
        plan = ke.build_query_plan(entities, cfg)
        assert len(plan["C01"]) == 1 and plan["C01"][0]["name"] == "ACME"


# ---------------------------------------------------------------------------
# Clasificacion de riesgo y excerpt
# ---------------------------------------------------------------------------

class TestRiskClassification:
    def test_spanish_and_english_terms(self):
        def cats(t: str) -> list[str]:
            return [m["category"] for m in ke.classify_risk_text(t)]

        def sev(t: str) -> str:
            return ke.classify_risk_text(t)[0]["severity"]

        assert "terrorism_financing" in cats("Financiación del terrorismo")
        assert sev("condenado por terrorismo") == "critical"
        assert "money_laundering" in cats("blanqueo de capitales")
        assert "money_laundering" in cats("sanctioned for money laundering")
        assert "fraud" in cats("acusado de estafa")
        assert "corruption_bribery" in cats("bribery scandal")
        assert "tax_crime" in cats("tax evasion")
        assert "fraud" in cats("fraude fiscal")

    def test_word_boundaries_and_plurals(self):
        assert ke.classify_risk_text("Delito de odio") == []
        keys = [m["keyword"] for m in ke.classify_risk_text("Terrorismos varios")]
        assert "terrorismo" in keys
        assert ke.classify_risk_text("") == []
        # 'estafa' no debe activarse dentro de otra palabra
        assert ke.classify_risk_text("estafador") == [] or all(m["keyword"] != "estafa" for m in ke.classify_risk_text("estafador"))

    def test_excerpt_and_hit_classification(self):
        text = "x" * 50 + " blanqueo de capitales " + "y" * 50
        matches = ke.classify_risk_text(text)
        top = matches[0]
        excerpt = ke.build_excerpt(text, top["start"], top["end"], window=10, max_chars=80)
        assert "blanqueo" in excerpt and len(excerpt) <= 80
        assert ke.build_excerpt("", 0, 0) == ""

        entity = {"entity_id": "P01", "kind": "person", "name": "Juan Perez Garcia", "aliases": []}
        hit = ke.classify_news_hit({
            "source": "gdelt", "query_name": "Juan Perez Garcia",
            "title": "Juan Perez Garcia condenado por blanqueo de capitales",
            "url": "https://news.example.com/a", "snippet": "<b>texto</b>",
            "published_at": "2026-12-15T10:00:00Z", "domain": "news.example.com",
        }, entity)
        assert hit["category"] == "money_laundering" and hit["severity"] == "critical"
        assert hit["name_match"]["in_title"] is True and hit["name_match"]["label"] == "exact"
        assert hit["requires_human_review"] is True
        assert hit["published_date"] == "2026-12-15" and hit["date_unknown"] is False
        assert "<b>" not in hit["snippet"]

        und = ke.classify_news_hit({
            "source": "gdelt", "title": "Juan Perez Garcia abre una oficina",
            "url": "https://news.example.com/b", "snippet": "",
        }, entity)
        assert und["category"] == "unclassified" and und["severity"] == "low"
        assert und["categories"] == ["unclassified"] and und["risk_keywords"] == []
        assert und["published_at"] == "" and und["date_unknown"] is True


# ---------------------------------------------------------------------------
# Parsers de watchlists
# ---------------------------------------------------------------------------

class TestWatchlistParsers:
    def test_make_watchlist_entry_normalizes(self):
        entry = ke.make_watchlist_entry(
            source="local", list_type="OFAC sanctions", entity_type="empresa", primary_name="ACME SL",
            aliases=["acme sl", "ACME ALIAS", "  "], countries=["ES", "es", "FR"],
            identifiers=[{"type": "cif", "value": "B12345674"}, {"type": "cif", "value": "B12345674"},
                         {"type": "x", "value": "-0-"}, "plain-id"],
            dates_of_birth=["01/01/1960", "dd/mm/yyyy", "1960"],
            programs=["CUBA", "CUBA"], reference="R1", url="https://example.com/e",
        )
        assert entry["list_type"] == "sanctions" and entry["entity_type"] == "company"
        assert entry["aliases"] == ["ACME ALIAS"]
        assert entry["countries"] == ["ES", "FR"]
        assert [i["value"] for i in entry["identifiers"]] == ["B12345674", "plain-id"]
        assert entry["dates_of_birth"] == ["01/01/1960", "1960"]
        assert entry["programs"] == ["CUBA"]
        assert ke.make_watchlist_entry(source="x", list_type="x", entity_type="person", primary_name="  ") is None
        assert ke.normalize_entity_type("vessel") == "other"
        assert ke.normalize_list_type("PEP list") == "pep"
        assert ke.normalize_list_type("debarment") == "debarment"
        assert ke.normalize_list_type("wanted") == "wanted"

    def test_parse_ofac_sdn(self):
        entries = ke.parse_ofac_sdn(SDN_CSV, ALT_CSV, ADD_CSV)
        by_ref = {e["reference"]: e for e in entries}
        assert set(by_ref) == {"1001", "1002", "1003", "1004"}

        comp = by_ref["1001"]
        assert comp["entity_type"] == "company" and comp["list_type"] == "sanctions"
        assert comp["primary_name"] == "ACME SANCTIONS SL"
        assert comp["programs"] == ["CUBA", "RUSSIA-EO14024"]
        assert "ACME ALTERNATIVA" in comp["aliases"] and "ACME ANTIGUA" in comp["aliases"]
        assert "NO ES ALIAS" not in comp["aliases"]
        assert comp["countries"] == ["Spain", "Cuba"]
        assert len(comp["addresses"]) == 2

        ind = by_ref["1002"]
        assert ind["entity_type"] == "person"
        assert "IVAN PETROFF" in ind["aliases"]
        assert "IVAN PETROV DUP" in ind["aliases"]
        assert ind["primary_name"] == "IVAN PETROV"

        vessel = by_ref["1003"]
        assert vessel["entity_type"] == "other"
        assert "Panama" in vessel["countries"]
        assert "propietario: Owner Corp" in vessel["remarks"]

        assert by_ref["1004"]["entity_type"] == "company"

    def test_parse_un_xml(self):
        entries = ke.parse_un_xml(UN_XML)
        assert len(entries) == 2
        ind, ent = entries
        assert ind["source"] == "un_sc" and ind["entity_type"] == "person"
        assert ind["primary_name"] == "MOHAMMAD HASSAN AKHUND"
        assert ind["aliases"] == ["MULLAH HASSAN"]
        assert ind["dates_of_birth"] == ["1957-01-01", "1956"]
        assert ind["identifiers"] == [{"type": "Passport", "value": "P04581926"}]
        assert "Afghanistan" in ind["countries"] and "Russia" not in ind["countries"]
        assert ind["programs"] == ["1988"]
        assert ind["reference"] == "AFi.001"
        assert ind["remarks"] == "Comentario de prueba"
        assert ent["entity_type"] == "company"
        assert ent["primary_name"] == "HAQQANI NETWORK"
        assert ent["aliases"] == ["HQN"]
        assert ent["reference"] == "AFi.002"

    def test_parse_uk_csv(self):
        entries = ke.parse_uk_csv(_uk_csv_bytes())
        by_ref = {e["reference"]: e for e in entries}
        assert set(by_ref) == {"AFG0006", "ENT0001", "SHIP0001"}

        ind = by_ref["AFG0006"]
        assert ind["entity_type"] == "person"
        assert ind["primary_name"] == "MOHAMMAD HASSAN AKHUND"
        assert "MOHAMMAD H. AKHUND" in ind["aliases"]
        assert "MULLAH HASSAN" in ind["aliases"]
        assert ind["dates_of_birth"] == ["1957-01-01", "1956"]
        assert {"type": "passport", "value": "P04581926"} in ind["identifiers"]
        assert "Afghanistan" in ind["countries"]
        assert "cargo: Lider" in ind["remarks"] and "UN ref: AFi.001" in ind["remarks"]
        assert "AFGHANISTAN" in ind["programs"]

        ent = by_ref["ENT0001"]
        assert ent["entity_type"] == "company" and ent["primary_name"] == "HAQQANI NETWORK"
        assert {"type": "registration", "value": "REG-12345"} in ent["identifiers"]

        ship = by_ref["SHIP0001"]
        assert ship["entity_type"] == "other" and ship["primary_name"] == "MV TEST VESSEL"
        assert {"type": "imo", "value": "IMO 7654321"} in ship["identifiers"]

    def test_parse_uk_csv_requires_header(self):
        with pytest.raises(ValueError):
            ke.parse_uk_csv(b"a,b,c\n1,2,3\n")

    def test_normalize_uk_dobs(self):
        assert ke._normalize_uk_dobs("01/02/1960") == ["1960-02-01"]
        assert ke._normalize_uk_dobs("00/00/1960") == ["1960"]
        assert ke._normalize_uk_dobs("dd/mm/yyyy; xx/xx/1960; 1965") == ["1960", "1965"]
        assert ke._normalize_uk_dobs("") == []

    def test_parse_eu_fsf_xml(self):
        entries = ke.parse_eu_fsf_xml(EU_XML)
        assert len(entries) == 2
        person, company = entries
        assert person["source"] == "eu_fsf" and person["entity_type"] == "person"
        assert person["primary_name"] == "IVAN PETROV"
        assert person["aliases"] == ["IVAN PETROFF"]
        assert person["dates_of_birth"] == ["1960-02-03"]
        assert person["identifiers"] == [{"type": "Passport", "value": "AB123456"}]
        assert "Russia" in person["countries"]
        assert person["programs"] == ["UKR"] and person["reference"] == "EU.001"
        assert "Incluido en lista UE" in person["remarks"]
        assert company["entity_type"] == "company" and company["primary_name"] == "EVIL CORP"
        assert company["programs"] == ["2012/1"] or company["programs"] == ["2022/1"]

    def test_parse_local_watchlist_csv_tsv_json(self, tmp_path):
        csv_path = tmp_path / "pep.csv"
        csv_path.write_text(
            "name,aliases,country,entity_type,list_type,identifiers,date_of_birth,remarks,reference\n"
            'Juan Perez Garcia,"J. Perez; Juancho",ES,person,PEP,"passport: AB123; cif:B12345674",01/01/1960,Nota PEP,PEP-1\n'
            ",,,,,,,,\n",
            encoding="utf-8",
        )
        entries = ke.parse_local_watchlist_file(csv_path)
        assert len(entries) == 1
        e = entries[0]
        assert e["source"] == "local:pep" and e["list_type"] == "pep" and e["entity_type"] == "person"
        assert e["aliases"] == ["J. Perez", "Juancho"]
        assert e["identifiers"] == [{"type": "passport", "value": "AB123"}, {"type": "cif", "value": "B12345674"}]
        assert e["reference"] == "PEP-1"

        tsv_path = tmp_path / "wanted.tsv"
        tsv_path.write_text("name\tlist_type\taliases\nFugitivo Uno\twanted\tF. Uno\n", encoding="utf-8")
        te = ke.parse_local_watchlist_file(tsv_path)
        assert te[0]["list_type"] == "wanted" and te[0]["aliases"] == ["F. Uno"]

        json_path = tmp_path / "internal.json"
        json_path.write_text(json.dumps({"entries": [{
            "name": "Empresa Local SL", "entity_type": "company", "list_type": "debarment",
            "aliases": "Empresa Local; EL SL", "countries": "ES; FR",
            "identifiers": {"cif": "B12345674"}, "dates_of_birth": "1960; 1961",
            "programs": ["P1"], "reference": "R-9", "url": "https://example.com/x",
        }]}), encoding="utf-8")
        je = ke.parse_local_watchlist_file(json_path)[0]
        assert je["entity_type"] == "company" and je["list_type"] == "debarment"
        assert je["aliases"] == ["Empresa Local", "EL SL"]
        assert je["countries"] == ["ES", "FR"]
        assert je["identifiers"] == [{"type": "cif", "value": "B12345674"}]
        assert je["programs"] == ["P1"]

        bad = tmp_path / "bad.xml"
        bad.write_text("<x/>", encoding="utf-8")
        with pytest.raises(ValueError):
            ke.parse_local_watchlist_file(bad)
        with pytest.raises(ValueError):
            ke.parse_local_watchlist_file(tmp_path / "missing.csv")

    def test_parse_local_watchlist_invalid_json(self, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text("{no json", encoding="utf-8")
        with pytest.raises(ValueError):
            ke.parse_local_watchlist_file(p)
        p2 = tmp_path / "scalar.json"
        p2.write_text("123", encoding="utf-8")
        with pytest.raises(ValueError):
            ke.parse_local_watchlist_file(p2)


# ---------------------------------------------------------------------------
# XML / feeds seguros
# ---------------------------------------------------------------------------

class TestXmlAndFeeds:
    def test_parse_xml_rejects_doctype_anywhere(self):
        with pytest.raises(ValueError):
            ke.parse_xml_bytes(b'<!DOCTYPE foo><foo/>')
        # DOCTYPE despues de los primeros 8 KB (antes no se detectaba)
        padded = b"<?xml version='1.0'?><root>" + b" " * 9000 + b"<!DOCTYPE x [<!ENTITY a 'b'>]></root>"
        with pytest.raises(ValueError):
            ke.parse_xml_bytes(padded)
        with pytest.raises(ValueError):
            ke.parse_xml_bytes(b"<root>" + b"x" * 9000 + b"<!entity a 'b'></root>")
        assert ke.parse_xml_bytes(b"<root><a>ok</a></root>").tag == "root"
        with pytest.raises(ValueError):
            ke.parse_xml_bytes(b"")
        with pytest.raises(ValueError):
            ke.parse_xml_bytes(b"<root>" + b"x" * 100 + b"</root>", max_bytes=50)

    def test_parse_rss_and_atom(self):
        items = ke.parse_feed_bytes(RSS_XML)
        assert len(items) == 3
        first = items[0]
        assert first["title"] == "Juan Perez Garcia imputado por fraude"
        assert first["link"] == "https://news.example.com/juan-1?utm_source=rss"
        assert "blanqueo de capitales" in first["description"]
        assert "alert" in first["description"]  # el XML se conserva; se sanea al construir el hit
        assert "alert" not in ke.strip_html(first["description"])
        assert "blanqueo de capitales" in ke.strip_html(first["description"])
        assert first["source"] == "Origen"
        assert first["source_url"] == "https://origin.example.com"
        assert items[1]["link"] == ""
        assert items[2]["link"] == "javascript:alert(1)"

        atom = ke.parse_feed_bytes(ATOM_XML)
        assert len(atom) == 2
        assert atom[0]["link"] == "https://atom.example.com/a1"
        assert atom[0]["pub_date"] == "2026-12-15T09:00:00Z"
        assert atom[1]["link"] == "https://atom.example.com/a2"

    def test_parse_feed_invalid(self):
        with pytest.raises(ParseError):
            ke.parse_feed_bytes(b"<rss><channel><item>")


# ---------------------------------------------------------------------------
# WatchlistIndex
# ---------------------------------------------------------------------------

class TestWatchlistIndex:
    def _entry(self, **kw):
        base = dict(source="ofac_sdn", list_type="sanctions", entity_type="company",
                    primary_name="ACME SANCTIONS SL", aliases=["ACME ALTERNATIVA"],
                    reference="R1", url="https://example.com/r1")
        base.update(kw)
        return ke.make_watchlist_entry(**base)

    def test_exact_alias_and_threshold(self):
        idx = ke.WatchlistIndex()
        idx.add(self._entry())
        assert len(idx) == 1
        res = idx.search("company", ["ACME SANCTIONS SL"])
        assert len(res) == 1 and res[0]["match_type"] == "exact" and res[0]["match_score"] == 100.0
        assert res[0]["homonym_risk"] == "medium"
        res_alias = idx.search("company", ["Acme Alternativa"])
        assert len(res_alias) == 1 and res_alias[0]["matched_name"] == "ACME ALTERNATIVA"
        assert res_alias[0]["matched_alias"] is True
        assert idx.search("company", ["Totalmente Distinta SL"]) == []
        assert idx.search("company", ["ACME SANCTIONS SL"], min_score=101) == []
        assert idx.search("company", []) == []

    def test_kind_compatibility(self):
        idx = ke.WatchlistIndex()
        idx.add(self._entry())
        idx.add(self._entry(source="local", entity_type="person", primary_name="JUAN PEREZ GARCIA", aliases=[]))
        idx.add(self._entry(source="local", entity_type="other", primary_name="ACME SANCTIONS SL", aliases=[]))
        comp = idx.search("company", ["ACME SANCTIONS SL"])
        # La entrada local es person y otra es other: ninguna es compatible con company.
        assert {m["source"] for m in comp} == {"ofac_sdn"}
        assert all(m["entry"]["entity_type"] == "company" for m in comp)
        pers = idx.search("person", ["Juan Perez Garcia"])
        assert len(pers) == 1 and pers[0]["entry"]["entity_type"] == "person"
        assert pers[0]["source"] == "local" and pers[0]["homonym_risk"] == "high"
        assert idx.search("person", ["ACME SANCTIONS SL"]) == []
        # Entrada unknown es compatible con persona y sociedad
        idx2 = ke.WatchlistIndex()
        idx2.add(self._entry(entity_type="unknown", primary_name="NOMBRE GENERICO SA", aliases=[]))
        assert len(idx2.search("company", ["Nombre Generico"])) == 1
        assert len(idx2.search("person", ["Nombre Generico"])) == 1
        # person -> homonym high en coincidencia por nombre
        pers = idx.search("person", ["Juan Perez Garcia"])
        assert len(pers) == 1 and pers[0]["homonym_risk"] == "high"

    def test_identifier_match(self):
        idx = ke.WatchlistIndex()
        idx.add(self._entry(identifiers=[{"type": "passport", "value": "AB123456"}]))
        res = idx.search("company", ["Nombre Que No Coincide"], [{"type": "passport", "value": "AB-123456"}])
        assert len(res) == 1
        assert res[0]["identifier_match"] is True and res[0]["match_score"] == 100.0
        assert res[0]["match_type"] == "identifier" and res[0]["homonym_risk"] == "low"
        assert idx.search("company", ["Nombre Que No Coincide"], [{"type": "id", "value": "AB12"}]) == []
        assert idx.search("company", ["Nombre Que No Coincide"], [{"type": "id", "value": "ZZ999999"}]) == []

    def test_sorting_and_max_matches(self):
        idx = ke.WatchlistIndex()
        idx.add(self._entry(source="local", list_type="watchlist", primary_name="ACME SANCTIONS SL", aliases=[], reference="R2"))
        idx.add(self._entry(source="un_sc", list_type="sanctions", primary_name="ACME SANCTIONS SL", aliases=[], reference="R3"))
        idx.add(self._entry(source="ofac_sdn", list_type="sanctions", primary_name="ACME SANCTIONS SL", aliases=[], reference="R1"))
        res = idx.search("company", ["ACME SANCTIONS SL"], max_matches=2)
        assert len(res) == 2
        assert res[0]["source"] == "ofac_sdn"  # misma puntuacion: sanctions antes que watchlist y orden alfabetico
        assert res[1]["source"] == "un_sc"


# ---------------------------------------------------------------------------
# HttpClient
# ---------------------------------------------------------------------------

class TestHttpClient:
    def test_fetch_cache_and_metadata(self, tmp_path):
        counter = {"n": 0}

        def handler(url, headers, idx):
            counter["n"] += 1
            return FakeResponse(200, b"contenido", {"Content-Type": "text/plain"})

        session = FakeSession(handler)
        state, now, mono = make_clock()
        client = make_client(tmp_path, session=session, now_func=now, monotonic_func=mono)
        r1 = client.request("https://example.test/data", params={"q": "acme"})
        assert r1.ok and r1.status == 200 and r1.content == b"contenido"
        assert r1.from_cache is False and r1.stale is False and r1.fetched_at
        assert "q=acme" in r1.url
        assert session.calls[0]["headers"]["User-Agent"].startswith(f"osint-edd-screener/{ke.SCREENER_VERSION} ")
        assert "contact: edd@example.org" in session.calls[0]["headers"]["User-Agent"]
        http_dir = tmp_path / "cache" / "http"
        bins = list(http_dir.glob("*.bin.gz"))
        metas = list(http_dir.glob("*.json"))
        assert len(bins) == 1 and len(metas) == 1
        meta = json.loads(metas[0].read_text(encoding="utf-8"))
        assert meta["url"].endswith("q=acme") and meta["size"] == len(b"contenido")
        assert meta["content_type"] == "text/plain" and "fetched_epoch" in meta

        r2 = client.request("https://example.test/data", params={"q": "acme"})
        assert r2.ok and r2.from_cache is True and r2.stale is False and r2.content == b"contenido"
        assert len(session.calls) == 1 and counter["n"] == 1
        # Namespace distinto genera otra clave de cache
        r3 = client.request("https://example.test/data", params={"q": "acme"}, cache_namespace="ns2")
        assert len(session.calls) == 2 and r3.from_cache is False

    def test_ttl_expiry_and_bypass(self, tmp_path):
        state, now, mono = make_clock()
        session = FakeSession(lambda u, h, i: FakeResponse(200, f"v{i}".encode()))
        client = make_client(tmp_path, session=session, cache_ttl_hours=12.0, now_func=now, monotonic_func=mono)
        assert client.request("https://example.test/x").content == b"v0"
        state["now"] += 11 * 3600
        assert client.request("https://example.test/x").content == b"v0"
        assert len(session.calls) == 1
        state["now"] += 2 * 3600
        fresh = client.request("https://example.test/x")
        assert fresh.from_cache is False and fresh.content == b"v1" and len(session.calls) == 2
        byp = client.request("https://example.test/x", bypass_cache=True)
        assert byp.from_cache is False and byp.content == b"v2" and len(session.calls) == 3

    def test_retries_backoff_and_stale_fallback(self, tmp_path):
        state, now, mono = make_clock()
        sleeps: list[float] = []

        def sleep_fn(seconds):
            sleeps.append(seconds)
            state["now"] += seconds

        seq = [FakeResponse(200, b"bueno"), FakeResponse(500, b""), FakeResponse(500, b""), FakeResponse(503, b"")]
        session = FakeSession(lambda u, h, i: seq.pop(0))
        client = make_client(tmp_path, session=session, retries=2, now_func=now, monotonic_func=mono,
                             sleep_func=sleep_fn, backoff_base=1.0)
        assert client.request("https://example.test/a").content == b"bueno"
        state["now"] += 13 * 3600
        stale = client.request("https://example.test/a")
        assert stale.ok is True and stale.from_cache is True and stale.stale is True
        assert stale.content == b"bueno" and "HTTP 503" in stale.error
        assert len(session.calls) == 4
        assert sleeps == [1.0, 2.0]

    def test_429_retry_after(self, tmp_path):
        state, now, mono = make_clock()
        sleeps: list[float] = []
        seq = [FakeResponse(429, b"", {"Retry-After": "7"}), FakeResponse(200, b"ok")]
        session = FakeSession(lambda u, h, i: seq.pop(0))
        client = make_client(tmp_path, session=session, retries=1, now_func=now, monotonic_func=mono,
                             sleep_func=sleeps.append)
        r = client.request("https://example.test/r")
        assert r.ok and r.content == b"ok" and sleeps == [7.0]

    def test_non_retryable_404(self, tmp_path):
        sleeps: list[float] = []
        session = FakeSession(lambda u, h, i: FakeResponse(404, b"no"))
        client = make_client(tmp_path, session=session, retries=3, sleep_func=sleeps.append)
        r = client.request("https://example.test/missing")
        assert r.ok is False and r.status == 404 and r.error == "HTTP 404"
        assert len(session.calls) == 1 and sleeps == []

    def test_network_exception_retry(self, tmp_path):
        sleeps: list[float] = []

        def handler(url, headers, idx):
            if idx < 2:
                return TimeoutError("timeout simulado")
            return FakeResponse(200, b"recuperado")

        session = FakeSession(handler)
        client = make_client(tmp_path, session=session, retries=2, sleep_func=sleeps.append, backoff_base=0.5)
        r = client.request("https://example.test/n")
        assert r.ok and r.content == b"recuperado"
        assert sleeps == [0.5, 1.0]
        # Sin cache, error de red devuelve ok=False
        session2 = FakeSession(lambda u, h, i: OSError("dns"))
        client2 = make_client(tmp_path / "c2", session=session2, retries=0)
        r2 = client2.request("https://example.test/n")
        assert r2.ok is False and r2.status == 0 and "dns" in r2.error

    def test_offline_mode(self, tmp_path):
        state, now, mono = make_clock()
        online = make_client(tmp_path, session=FakeSession(lambda u, h, i: FakeResponse(200, b"cacheado")),
                             now_func=now, monotonic_func=mono)
        assert online.request("https://example.test/o").ok
        offline_session = FakeSession(None)
        offline = make_client(tmp_path, session=offline_session, offline=True, cache_ttl_hours=1.0,
                              now_func=now, monotonic_func=mono)
        r = offline.request("https://example.test/o")
        assert r.ok and r.from_cache and r.content == b"cacheado" and r.stale is False
        state["now"] += 7200
        r_stale = offline.request("https://example.test/o")
        assert r_stale.ok and r_stale.from_cache and r_stale.stale is True
        r_miss = offline.request("https://example.test/no-existe")
        assert r_miss.ok is False and "offline" in r_miss.error
        assert offline_session.calls == []

    def test_max_bytes(self, tmp_path):
        session = FakeSession(lambda u, h, i: FakeResponse(200, b"x" * 100, {"Content-Length": "100"}))
        client = make_client(tmp_path, session=session, max_bytes=10)
        r = client.request("https://example.test/big")
        assert r.ok is False and "maximo" in r.error
        # Sin Content-Length, el corte se hace al leer por streaming
        session2 = FakeSession(lambda u, h, i: FakeResponse(200, b"x" * 100))
        client2 = make_client(tmp_path / "c2", session=session2, max_bytes=10)
        r2 = client2.request("https://example.test/big2")
        assert r2.ok is False and "maximo" in r2.error

    def test_corrupt_cache_is_refetched(self, tmp_path):
        counter = {"n": 0}

        def handler(url, headers, idx):
            counter["n"] += 1
            return FakeResponse(200, b"ok")

        session = FakeSession(handler)
        client = make_client(tmp_path, session=session)
        assert client.request("https://example.test/c").ok
        cache_dir = tmp_path / "cache" / "http"
        for bin_path in cache_dir.glob("*.bin.gz"):
            bin_path.write_bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03basura")
        r = client.request("https://example.test/c")
        assert r.ok and r.from_cache is False and counter["n"] == 2
        for bin_path in cache_dir.glob("*.bin.gz"):
            bin_path.write_bytes(b"no es gzip")
        r2 = client.request("https://example.test/c")
        assert r2.ok and r2.from_cache is False and counter["n"] == 3

    def test_secret_params_stripped_and_not_in_cache(self, tmp_path):
        session = FakeSession(lambda u, h, i: FakeResponse(200, b"ok"))
        client = make_client(tmp_path, session=session)
        r = client.request("https://example.test/api", params={
            "q": "acme", "api_key": "SECRETO-1", "apikey": "SECRETO-2",
            "access_key": "SECRETO-3", "secret": "SECRETO-4",
        })
        assert r.ok
        assert "SECRETO" not in r.url and "q=acme" in r.url
        assert "api_key=SECRETO-1" in session.calls[0]["url"]
        for path in (tmp_path / "cache").rglob("*"):
            if path.is_file():
                assert b"SECRETO" not in path.read_bytes()

    def test_throttle_per_host(self, tmp_path):
        state, now, mono = make_clock(100.0)
        sleeps: list[float] = []

        def sleep_fn(seconds):
            sleeps.append(seconds)
            state["now"] += seconds

        session = FakeSession(lambda u, h, i: FakeResponse(200, b"ok"))
        client = make_client(tmp_path, session=session, now_func=now, monotonic_func=mono, sleep_func=sleep_fn)
        client.set_min_interval("api.example.test", 6.0)
        client.request("https://api.example.test/a")
        client.request("https://api.example.test/b")
        assert sleeps == [6.0]
        client.request("https://other.example.test/c")
        assert sleeps == [6.0]
        state["now"] += 10
        client.request("https://api.example.test/d")
        assert sleeps == [6.0]

    def test_custom_headers_and_agent(self, tmp_path):
        session = FakeSession(lambda u, h, i: FakeResponse(200, b"ok"))
        client = make_client(tmp_path, session=session, user_agent="AgenteCustom/1.0")
        client.request("https://example.test/a", headers={"X-Api-Key": "K1", "Accept": "application/json"})
        sent = session.calls[0]["headers"]
        assert sent["X-Api-Key"] == "K1" and sent["Accept"] == "application/json"
        assert sent["User-Agent"] == "AgenteCustom/1.0"
        assert session.headers["User-Agent"] == "AgenteCustom/1.0"
        client.close()
        assert session.closed is True

    def test_retry_after_http_date(self, tmp_path):
        client = make_client(tmp_path, session=FakeSession(lambda u, h, i: FakeResponse(200, b"ok")))
        resp = FakeResponse(429, b"", {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"})
        # Fecha en el pasado -> 0.0; fecha numerica -> valor limitado a 120
        assert client._retry_after_seconds(resp) == 0.0
        assert client._retry_after_seconds(FakeResponse(429, b"", {"Retry-After": "999"})) == 120.0
        assert client._retry_after_seconds(FakeResponse(429, b"", {})) is None


# ---------------------------------------------------------------------------
# Registro: GLEIF y VIES
# ---------------------------------------------------------------------------

def _company(eid="C01", name="Construcciones Ejemplo S.L.", identifiers=None, country="ES"):
    return {
        "entity_id": eid, "kind": "company", "name": name, "aliases": [], "country": country,
        "identifiers": list(identifiers if identifiers is not None else []),
        "roles": [], "notes": [], "source_files": [],
    }


def _gleif_record(lei: str, name: str, *, registered_as: str = "", status: str = "ACTIVE",
                  reg_status: str = "ISSUED", other_names=None) -> dict:
    return {
        "id": lei,
        "attributes": {
            "lei": lei,
            "entity": {
                "legalName": {"name": name},
                "otherNames": list(other_names or []),
                "status": status,
                "jurisdiction": "ES",
                "registeredAs": registered_as,
                "legalAddress": {"addressLines": ["Calle 1"], "city": "Madrid", "country": "ES"},
            },
            "registration": {"status": reg_status},
        },
    }


class TestRegistryChecks:
    def test_vat_candidates(self):
        def cands(identifiers, country="ES"):
            return ke.vat_candidates(_company(identifiers=identifiers, country=country), "ES")

        assert cands([{"type": "cif", "value": "B12345674"}]) == [{"country": "ES", "vat": "B12345674"}]
        assert cands([{"type": "vat", "value": "FR12345678901"}], country="FR") == [{"country": "FR", "vat": "12345678901"}]
        assert cands([{"type": "nif", "value": "X1234567L"}, {"type": "nif", "value": "X-1234567-L"}]) == [
            {"country": "ES", "vat": "X1234567L"}]
        assert cands([{"type": "nif", "value": "X1234567L"}], country="US") == []
        assert cands([{"type": "lei", "value": GLEIF_LEI}, {"type": "id", "value": "1234"}]) == []
        many = [{"type": "cif", "value": f"B1234567{i}"} for i in range(8)]
        assert len(cands(many)) == 5

    def test_gleif_record_summary(self):
        rec = {
            "id": "LEI1",
            "attributes": {
                "entity": {
                    "legalName": {"name": "ACME SL"}, "otherNames": [{"name": "ACME OLD"}, "ACME ALT"],
                    "status": "ACTIVE", "jurisdiction": "ES", "legalForm": {"id": "SE"},
                    "registeredAs": "B12345674", "creationDate": "2001-01-01",
                    "legalAddress": {"addressLines": ["Calle 1", "Piso 2"], "city": "Madrid", "country": "ES"},
                    "registeredAt": {"id": "RA000001"},
                },
                "registration": {"status": "ISSUED", "lastUpdateDate": "2026-01-01T00:00:00Z",
                                 "otherValidationAuthorities": [{"validatedAs": "B99999999"}]},
            },
        }
        out = ke._gleif_record_summary(rec)
        assert out["lei"] == "LEI1" and out["legal_name"] == "ACME SL"
        assert out["other_names"] == ["ACME OLD", "ACME ALT"]
        assert out["registered_as"] == "B12345674"
        assert set(out["validated_as"]) == {"B12345674", "B99999999"}
        assert out["address"] == "Calle 1 Piso 2" and out["city"] == "Madrid"
        assert out["entity_status"] == "ACTIVE" and out["registration_status"] == "ISSUED"
        assert out["api_url"].endswith("/lei-records/LEI1")
        assert ke._gleif_record_summary({})["api_url"] == "https://www.gleif.org/"

    def test_extract_leis(self):
        comp = _company(identifiers=[
            {"type": "lei", "value": GLEIF_LEI}, {"type": "cif", "value": "B12345674"},
            {"type": "id", "value": "959800BETAA000000032"},
            {"type": "id", "value": "959800BETA0000000001"}, {"type": "lei", "value": GLEIF_LEI},
        ])
        assert ke._extract_leis(comp) == [GLEIF_LEI, "959800BETAA000000032"]

    def test_registry_happy_path(self, tmp_path):
        calls = []

        def handler(url, headers, idx):
            calls.append(url)
            if "/lei-records/" in url:
                return {"data": GLEIF_RECORD}
            if "vies/rest-api/ms/ES/vat/B12345674" in url:
                return {"isValid": True, "name": "CONSTRUCCIONES EJEMPLO SL", "address": "Madrid",
                        "userError": "", "requestDate": "2026-12-17T00:00:00Z"}
            return FakeResponse(404, b"no")

        cfg = ke.load_config(None)
        comp = _company(identifiers=[{"type": "lei", "value": GLEIF_LEI}, {"type": "cif", "value": "B12345674"}])
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(handler))
        results, findings, summary = ke.run_registry_checks(client, cfg, [comp], statuses)
        res = results["C01"]
        assert res["gleif"]["status"] == "found"
        assert res["gleif"]["best_match"]["legal_name"] == "CONSTRUCCIONES EJEMPLO SL"
        assert res["gleif"]["best_match"]["name_similarity"] == 100.0
        assert res["gleif"]["best_match"]["name_match"] == "exact"
        assert res["gleif"]["queries"][0]["query_type"] == "lei"
        assert res["vies"]["status"] == "valid"
        assert res["vies"]["checks"][0]["valid"] is True
        assert [f["code"] for f in findings] == ["VAT_VALID"]
        assert findings[0]["severity"] == "info" and findings[0]["entity_id"] == "C01"
        st = {s["source"]: s for s in statuses}
        assert st["gleif"]["status"] == "ok" and st["gleif"]["items"] == 1
        assert st["vies"]["status"] == "ok" and st["vies"]["items"] == 1
        assert summary["gleif_calls"] == 1 and summary["vies_calls"] == 1

    def test_registry_lei_not_found_and_unavailable(self, tmp_path):
        cfg = ke.load_config(None)
        comp = _company(identifiers=[{"type": "lei", "value": GLEIF_LEI}])
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(lambda u, h, i: FakeResponse(404, b"missing")))
        results, findings, _summary = ke.run_registry_checks(client, cfg, [comp], statuses)
        codes = [f["code"] for f in findings]
        # Un 404 es respuesta definitiva del servicio (LEI no existe), no una caida.
        assert codes == ["LEI_NOT_FOUND"]
        assert results["C01"]["gleif"]["queries"][0]["status"] == "not_found"
        assert results["C01"]["vies"]["status"] == "skipped"
        st = {s["source"]: s for s in statuses}
        assert st["gleif"]["status"] == "ok" and st["gleif"]["items"] == 0
        assert st["vies"]["status"] == "skipped"

        cfg2 = ke.load_config(None)
        statuses2: list = []
        client2 = make_client(tmp_path / "c2", session=FakeSession(lambda u, h, i: FakeResponse(500, b"err")))
        results2, findings2, _ = ke.run_registry_checks(client2, cfg2, [comp], statuses2)
        assert results2["C01"]["gleif"]["queries"][0]["status"] == "error"
        assert {s["source"]: s for s in statuses2}["gleif"]["status"] == "unavailable"
        assert [f["code"] for f in findings2].count("SOURCE_UNAVAILABLE") == 1

    def test_registry_lei_mismatch_inactive_uncorroborated(self, tmp_path):
        record = _gleif_record("959800BETAB000000095", "OTRA SOCIEDAD DISTINTA SL",
                               registered_as="B99999999", status="INACTIVE", reg_status="LAPSED")
        cfg = ke.load_config(None)
        cfg["sources"]["registry"]["vies"] = False
        comp = _company(identifiers=[{"type": "lei", "value": "959800BETAB000000095"}, {"type": "cif", "value": "B12345674"}])
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(lambda u, h, i: {"data": record}))
        results, findings, _ = ke.run_registry_checks(client, cfg, [comp], statuses)
        by_code = {f["code"]: f for f in findings}
        assert by_code["LEI_NAME_MISMATCH"]["severity"] == "high"
        assert by_code["LEI_NOT_ACTIVE"]["severity"] == "medium"
        assert by_code["REGISTRY_ID_NOT_CORROBORATED"]["severity"] == "low"
        assert by_code["REGISTRY_ID_NOT_CORROBORATED"]["details"]["lei"] == "959800BETAB000000095"
        assert {s["source"]: s for s in statuses}["vies"]["status"] == "disabled"

    def test_registry_lei_name_variation(self, tmp_path):
        record = _gleif_record(GLEIF_LEI, "CONSTRUCCIONES EJEMPLOS SL", registered_as="B12345674")
        cfg = ke.load_config(None)
        comp = _company(identifiers=[{"type": "lei", "value": GLEIF_LEI}, {"type": "cif", "value": "B12345674"}])
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(lambda u, h, i: {"data": record}))
        _res, findings, _ = ke.run_registry_checks(client, cfg, [comp], statuses)
        by_code = {f["code"]: f for f in findings}
        assert by_code["LEI_NAME_VARIATION"]["severity"] == "low"
        assert by_code["LEI_NAME_VARIATION"]["requires_human_review"] is False
        assert "LEI_NAME_MISMATCH" not in by_code

    def test_registry_name_search_paths(self, tmp_path):
        cfg = ke.load_config(None)
        cfg["sources"]["registry"]["vies"] = False

        # Coincidencia parcial (85.3) -> variacion de nombre leve; sin identificador fiscal no hay corroboracion
        beta = _gleif_record("959800BETA0000000001", "INVERSIONES BETA GLOBAL SL")
        comp = _company(name="Inversiones Beta S.A.")
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(lambda u, h, i: {"data": [beta]}))
        results, findings, _ = ke.run_registry_checks(client, cfg, [comp], statuses)
        assert results["C01"]["gleif"]["status"] == "found"
        assert results["C01"]["gleif"]["queries"][0]["query_type"] == "name"
        by_code = {f["code"]: f for f in findings}
        assert by_code["LEI_NAME_VARIATION"]["severity"] == "low"
        assert results["C01"]["gleif"]["best_match"]["name_similarity"] == 85.3

        # Sin coincidencias >= 80
        statuses2: list = []
        client2 = make_client(tmp_path / "c2", session=FakeSession(lambda u, h, i: {"data": []}))
        results2, findings2, _ = ke.run_registry_checks(client2, cfg, [comp], statuses2)
        assert [f["code"] for f in findings2] == ["GLEIF_NO_MATCH"]
        assert findings2[0]["severity"] == "info" and findings2[0]["requires_human_review"] is False
        assert results2["C01"]["gleif"]["status"] == "checked"
        assert {s["source"]: s for s in statuses2}["gleif"]["status"] == "ok"

    def test_registry_query_limits(self, tmp_path):
        cfg = ke.load_config(None)
        cfg["registry"]["max_gleif_queries"] = 1
        cfg["registry"]["max_vies_queries"] = 1
        beta = _gleif_record("959800BETA0000000001", "INVERSIONES BETA SA")
        comps = [
            _company("C01", "Inversiones Beta S.A."),
            _company("C02", "Inversiones Beta S.A."),
        ]

        def handler(url, headers, idx):
            if "gleif" in url:
                return {"data": [beta]}
            return {"isValid": True, "name": "INVERSIONES BETA SA", "userError": ""}

        # Ambas sociedades tienen CIF para forzar tambien el limite VIES
        for c in comps:
            c["identifiers"] = [{"type": "cif", "value": "B12345674"}]
        # La primera consulta GLEIF usa identificador LEI? No: usara nombre; limitamos a 1.
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(handler))
        _results, findings, summary = ke.run_registry_checks(client, cfg, comps, statuses)
        limits = [f for f in findings if f["code"] == "REGISTRY_QUERY_LIMIT"]
        assert len(limits) == 2
        assert summary["gleif_calls"] == 1 and summary["vies_calls"] == 1
        assert {f["source"] for f in limits} == {"gleif", "vies"}

    def test_vies_invalid_name_mismatch_and_errors(self, tmp_path):
        cfg = ke.load_config(None)
        cfg["registry"]["max_vies_queries"] = 10
        cfg["sources"]["registry"]["gleif"] = False  # prueba centrada solo en VIES
        comp = _company(identifiers=[{"type": "cif", "value": "B12345674"}])

        # VIES invalido
        client = make_client(tmp_path / "a", session=FakeSession(
            lambda u, h, i: {"isValid": False, "userError": "INVALID", "name": "", "address": ""}))
        statuses: list = []
        results, findings, _ = ke.run_registry_checks(client, cfg, [comp], statuses)
        assert [f["code"] for f in findings] == ["VAT_INVALID"]
        assert findings[0]["severity"] == "medium"
        assert results["C01"]["vies"]["status"] == "invalid"

        # VIES valido pero nombre muy distinto -> VAT_NAME_MISMATCH
        client2 = make_client(tmp_path / "b", session=FakeSession(
            lambda u, h, i: {"isValid": True, "userError": "", "name": "OTRA EMPRESA TOTALMENTE DISTINTA SL"}))
        statuses2: list = []
        _r, findings2, _ = ke.run_registry_checks(client2, cfg, [comp], statuses2)
        codes = [f["code"] for f in findings2]
        assert "VAT_NAME_MISMATCH" in codes and "VAT_VALID" in codes

        # Servicio no disponible (userError MS_UNAVAILABLE) -> VAT_CHECK_UNAVAILABLE, estado partial
        client3 = make_client(tmp_path / "c", session=FakeSession(
            lambda u, h, i: {"isValid": False, "userError": "MS_UNAVAILABLE", "name": ""}))
        statuses3: list = []
        _r, findings3, _ = ke.run_registry_checks(client3, cfg, [comp], statuses3)
        assert [f["code"] for f in findings3] == ["VAT_CHECK_UNAVAILABLE"]
        assert {s["source"]: s for s in statuses3}["vies"]["status"] == "partial"

        # Error HTTP -> VAT_CHECK_UNAVAILABLE + estado unavailable
        client4 = make_client(tmp_path / "d", session=FakeSession(lambda u, h, i: FakeResponse(503, b"down")))
        statuses4: list = []
        _r, findings4, _ = ke.run_registry_checks(client4, cfg, [comp], statuses4)
        assert [f["code"] for f in findings4] == ["VAT_CHECK_UNAVAILABLE"]
        assert {s["source"]: s for s in statuses4}["vies"]["status"] == "unavailable"

    def test_registry_disabled(self):
        cfg = ke.load_config(None)
        statuses: list = []
        results, findings, summary = ke.run_registry_checks(
            make_client(Path("."), session=FakeSession(None)), cfg,
            [_company(identifiers=[{"type": "cif", "value": "B12345674"}])], statuses, enabled_flag=False)
        assert findings == [] and summary["gleif_calls"] == 0
        st = {s["source"]: s for s in statuses}
        assert st["gleif"]["status"] == "disabled" and st["vies"]["status"] == "disabled"
        assert results["C01"]["gleif"]["status"] == "skipped"


# ---------------------------------------------------------------------------
# OpenSanctions
# ---------------------------------------------------------------------------

class TestOpenSanctions:
    def test_skipped_without_key(self, tmp_path):
        cfg = ke.load_config(None)
        statuses: list = []
        client = make_client(tmp_path, session=FakeSession(None))
        out = ke.run_opensanctions(client, cfg, [{"entity_id": "P01", "kind": "person", "name": "Juan Perez"}], statuses)
        assert out == {"P01": []}
        assert statuses[0]["source"] == "opensanctions" and statuses[0]["status"] == "skipped"
        assert "API key" in statuses[0]["detail"]
        assert client.session.calls == []

    def test_matches_pep_and_filters(self, tmp_path):
        cfg = ke.load_config(None)
        secret = "OS-SECRET-999"
        cfg["api_keys"]["opensanctions"] = secret
        payload = {"results": [
            {"id": "NK-1", "caption": "Juan Perez Garcia", "schema": "Person", "score": 0.9,
             "topics": ["role.pep"], "datasets": [],
             "properties": {"name": ["Juan Perez Garcia", "Juancho"], "country": ["es"],
                            "birthDate": ["1960-01-01"], "passportNumber": ["AB123456"]}},
            {"id": "NK-2", "caption": "Empresa Ejemplo SL", "schema": "Company", "score": 0.8,
             "topics": ["role.pep"], "datasets": []},
            {"id": "NK-3", "caption": "Juan Perez Garcia", "schema": "Person", "score": 0.2,
             "topics": ["role.pep"], "datasets": []},
        ]}
        session = FakeSession(lambda u, h, i: payload)
        client = make_client(tmp_path, session=session)
        entities = [
            {"entity_id": "P01", "kind": "person", "name": "Juan Perez Garcia"},
            {"entity_id": "C01", "kind": "company", "name": "Empresa Ejemplo S.L."},
        ]
        statuses: list = []
        out = ke.run_opensanctions(client, cfg, entities, statuses)
        assert len(out["P01"]) == 1 and len(out["C01"]) == 1
        match = out["P01"][0]
        assert match["source"] == "opensanctions" and match["match_type"] == "api_result"
        assert match["list_type"] == "pep" and match["list_types"] == ["pep"]
        assert match["entry"]["primary_name"] == "Juan Perez Garcia"
        assert match["entry"]["aliases"] == ["Juancho"]
        assert match["entry"]["dates_of_birth"] == ["1960-01-01"]
        assert match["match_score"] == 90.0
        assert match["entry"]["identifiers"][0]["value"] == "AB123456"
        assert match["homonym_risk"] == "high"
        assert all(m["match_score"] >= 60.0 for m in out["C01"])
        assert session.calls[0]["headers"]["Authorization"] == f"ApiKey {secret}"
        assert "userError" not in statuses[0]["detail"] and secret not in json.dumps(statuses)
        assert statuses[0]["status"] == "ok" and statuses[0]["items"] == 2
        assert secret not in json.dumps(out)

    def test_opensanctions_errors(self, tmp_path):
        cfg = ke.load_config(None)
        cfg["api_keys"]["opensanctions"] = "K"
        session = FakeSession(lambda u, h, i: FakeResponse(500, b"boom"))
        statuses: list = []
        out = ke.run_opensanctions(make_client(tmp_path, session=session), cfg,
                                   [{"entity_id": "P01", "kind": "person", "name": "X"}], statuses)
        assert out == {"P01": []}
        assert statuses[0]["status"] == "unavailable"
        # Parcial: primer resultado ok, segundo error
        seq = [FakeResponse(200, json.dumps({"results": []})), FakeResponse(500, b"boom")]
        statuses2: list = []
        ke.run_opensanctions(make_client(tmp_path / "c2", session=FakeSession(lambda u, h, i: seq.pop(0))), cfg,
                             [{"entity_id": "P01", "kind": "person", "name": "X"},
                              {"entity_id": "P02", "kind": "person", "name": "Y"}], statuses2)
        assert statuses2[0]["status"] == "partial"

    def test_opensanctions_disabled(self, tmp_path):
        cfg = ke.load_config(None)
        statuses: list = []
        ke.run_opensanctions(make_client(tmp_path, session=FakeSession(None)), cfg, [], statuses, enabled_flag=False)
        assert statuses[0]["status"] == "disabled"


# ---------------------------------------------------------------------------
# Noticias
# ---------------------------------------------------------------------------

def _news_cfg():
    cfg = ke.load_config(None)
    cfg["sources"]["news"]["google_news_rss"] = False
    cfg["sources"]["news"]["bing_news_rss"] = False
    cfg["news"]["gdelt_min_interval_seconds"] = 0  # sin esperas reales en los tests
    cfg["news"]["gdelt_max_query_chars"] = 2000  # una sola consulta por nombre
    return cfg


class TestNewsPipeline:
    def test_parse_gdelt_json(self):
        arts = ke.parse_gdelt_json(GDELT_JSON.decode("utf-8"))
        assert len(arts) == 3
        assert arts[0]["url"] == "https://news.example.com/juan-1"
        assert arts[0]["seendate"] == "20261215T101010Z"
        assert ke.parse_gdelt_json('{"articles": []}') == []
        assert ke.parse_gdelt_json('{"other": 1}') == []
        for bad in ("", "   ", "<html>error</html>", "{no json"):
            with pytest.raises(ValueError):
                ke.parse_gdelt_json(bad)

    def test_name_in_text_match(self):
        ent = {"entity_id": "P01", "kind": "person", "name": "Juan Perez Garcia", "aliases": ["J. Perez"]}
        m = ke.name_in_text_match(ent, "Investigan a Juan Perez Garcia por fraude")
        assert m == {"in_title": True, "in_text": True, "score": 97.0, "label": "exact"}
        assert ke.name_in_text_match(ent, "Caso Juan Pérez García")["in_title"] is True
        assert ke.name_in_text_match(ent, "JUANPEREZGARCIA")["in_title"] is True
        snippet = ke.name_in_text_match(ent, "Titular generico", "Mencion a Juan Perez Garcia en el texto")
        assert snippet == {"in_title": False, "in_text": True, "score": 86.0, "label": "partial"}
        assert ke.name_in_text_match(ent, "Otra noticia sin relacion")["in_text"] is False
        assert ke.name_in_text_match(ent, "Juan Perez habla de economia")["in_text"] is False
        comp = {"entity_id": "C01", "kind": "company", "name": "Construcciones Ejemplo S.L.", "aliases": []}
        assert ke.name_in_text_match(comp, "Construcciones Ejemplo acusada de fraude")["in_title"] is True
        assert ke.name_in_text_match({"kind": "person", "name": "", "aliases": []}, "x")["in_text"] is False

    def test_fetch_gdelt_news(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": []}
        plan = ke.build_query_plan([ent], cfg)
        since_dt = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        now_dt = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
        session = FakeSession(lambda u, h, i: FakeResponse(200, GDELT_JSON))
        statuses: list = []
        findings: list = []
        hits = ke.fetch_gdelt_news(make_client(tmp_path, session=session), cfg, [ent], plan, statuses, findings,
                                   since_dt=since_dt, now_dt=now_dt)
        assert len(hits) == 1
        hit = hits[0]
        assert hit["title"] == "Juan Perez Garcia imputado por blanqueo de capitales"
        assert hit["published_at"] == "2026-12-15T10:10:10Z"
        assert hit["domain"] == "news.example.com"
        url = session.calls[0]["url"]
        assert "startdatetime=20261201000000" in url and "enddatetime" not in url
        assert statuses[-1]["status"] == "ok" and statuses[-1]["items"] == 1
        assert findings == []

    def test_fetch_gdelt_429_abort_and_partial(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": ["ACME Norte"]}
        plan = ke.build_query_plan([ent], cfg)
        assert len(plan["C01"]) == 2
        since_dt = datetime(2026, 12, 1, tzinfo=UTC)
        now_dt = datetime(2026, 12, 17, tzinfo=UTC)

        session = FakeSession(lambda u, h, i: FakeResponse(429, b"rate limit", {"Retry-After": "1"}))
        statuses: list = []
        findings: list = []
        hits = ke.fetch_gdelt_news(make_client(tmp_path / "a", session=session), cfg, [ent], plan, statuses, findings,
                                   since_dt=since_dt, now_dt=now_dt)
        assert hits == [] and len(session.calls) == 1
        assert statuses[-1]["status"] == "unavailable"
        assert "omitidas" in statuses[-1]["detail"]
        assert [f["code"] for f in findings] == ["SOURCE_UNAVAILABLE"]

        seq = [FakeResponse(200, GDELT_JSON), FakeResponse(500, b"error")]
        session2 = FakeSession(lambda u, h, i: seq.pop(0))
        statuses2: list = []
        findings2: list = []
        hits2 = ke.fetch_gdelt_news(make_client(tmp_path / "b", session=session2), cfg, [ent], plan, statuses2, findings2,
                                    since_dt=since_dt, now_dt=now_dt)
        assert len(hits2) == 1
        assert statuses2[-1]["status"] == "partial"
        assert findings2 and findings2[0]["code"] == "SOURCE_UNAVAILABLE"

    def test_fetch_gdelt_non_json_200_counts_as_error(self, tmp_path):
        # GDELT puede responder HTTP 200 con texto de error ("Your query was too short or too long.").
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": []}
        plan = ke.build_query_plan([ent], cfg)
        since_dt = datetime(2026, 12, 1, tzinfo=UTC)
        now_dt = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
        session = FakeSession(lambda u, h, i: FakeResponse(200, b"Your query was too short or too long.\n"))
        statuses: list = []
        findings: list = []
        hits = ke.fetch_gdelt_news(make_client(tmp_path, session=session), cfg, [ent], plan, statuses, findings,
                                   since_dt=since_dt, now_dt=now_dt)
        assert hits == []
        st = statuses[-1]
        assert st["status"] == "unavailable" and st["items"] == 0
        assert "0 consultas correctas" in st["detail"] and "1 errores" in st["detail"]
        assert [f["code"] for f in findings] == ["SOURCE_UNAVAILABLE"]

    def test_gdelt_url_stable_across_day_for_cache(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": []}
        plan = ke.build_query_plan([ent], cfg)
        since_dt = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        online_session = FakeSession(lambda u, h, i: FakeResponse(200, GDELT_JSON))
        client = make_client(tmp_path, session=online_session)
        statuses: list = []
        findings: list = []
        h1 = ke.fetch_gdelt_news(client, cfg, [ent], plan, statuses, findings,
                                 since_dt=since_dt, now_dt=datetime(2026, 12, 17, 8, 0, tzinfo=UTC))
        assert len(h1) == 1 and len(online_session.calls) == 1

        offline = make_client(tmp_path, session=FakeSession(None), offline=True)
        statuses2: list = []
        findings2: list = []
        h2 = ke.fetch_gdelt_news(offline, cfg, [ent], plan, statuses2, findings2,
                                 since_dt=since_dt, now_dt=datetime(2026, 12, 17, 20, 0, tzinfo=UTC))
        assert len(h2) == 1 and statuses2[-1]["status"] == "ok"
        assert statuses2[-1]["from_cache"] is True

    def test_fetch_google_and_bing_rss(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": []}
        plan = ke.build_query_plan([ent], cfg)
        # Desactivados por defecto
        statuses: list = []
        findings: list = []
        session = FakeSession(None)
        client = make_client(tmp_path, session=session)
        assert ke.fetch_google_rss_news(client, cfg, [ent], plan, statuses, findings) == []
        assert ke.fetch_bing_rss_news(client, cfg, [ent], plan, statuses, findings) == []
        st = {s["source"]: s for s in statuses}
        assert st["google_news_rss"]["status"] == "disabled" and st["bing_news_rss"]["status"] == "disabled"
        assert session.calls == []

        google_xml = (
            b'<rss version="2.0"><channel><item>'
            b'<title>Titular acusado de fraude - Medio Ejemplo</title>'
            b'<link>https://news.google.com/rss/articles/CBMi</link>'
            b'<description>Resumen</description><pubDate>Wed, 16 Dec 2026 10:00:00 GMT</pubDate>'
            b'<source url="https://www.medio.example.com">Medio Ejemplo</source>'
            b'</item></channel></rss>'
        )
        cfg["sources"]["news"]["google_news_rss"] = True
        cfg["sources"]["news"]["bing_news_rss"] = True
        cfg["news"]["google_news_editions"] = [{"hl": "es", "gl": "ES", "ceid": "ES:es"}]
        cfg["news"]["bing_markets"] = ["es-ES"]

        def handler(url, headers, idx):
            if "news.google" in url:
                return FakeResponse(200, google_xml)
            return FakeResponse(200, RSS_XML)

        session2 = FakeSession(handler)
        client2 = make_client(tmp_path / "c2", session=session2)
        statuses2: list = []
        findings2: list = []
        gh = ke.fetch_google_rss_news(client2, cfg, [ent], plan, statuses2, findings2)
        assert len(gh) == 1
        assert gh[0]["title"] == "Titular acusado de fraude"
        assert gh[0]["source_name"] == "Medio Ejemplo"
        assert gh[0]["domain"] == "medio.example.com"
        assert gh[0]["source"] == "google_news_rss"
        bh = ke.fetch_bing_rss_news(client2, cfg, [ent], plan, statuses2, findings2)
        assert len(bh) == 1
        st2 = {s["source"]: s for s in statuses2}
        assert st2["google_news_rss"]["status"] == "ok" and st2["bing_news_rss"]["status"] == "ok"
        assert findings2 == []

    def test_fetch_newsapi(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "C01", "kind": "company", "name": "ACME SL", "aliases": []}
        plan = ke.build_query_plan([ent], cfg)
        since_dt = datetime(2026, 12, 1, tzinfo=UTC)
        now_dt = datetime(2026, 12, 17, tzinfo=UTC)
        statuses: list = []
        findings: list = []
        session = FakeSession(None)
        assert ke.fetch_newsapi_news(make_client(tmp_path / "a", session=session), cfg, [ent], plan, statuses, findings,
                                     since_dt=since_dt, now_dt=now_dt) == []
        assert statuses[-1]["status"] == "skipped" and session.calls == []

        secret = "NEWSAPI-SECRET-1"
        cfg["api_keys"]["newsapi"] = secret
        payload = {"status": "ok", "articles": [
            {"title": "ACME SL investigada por fraude", "url": "https://newsapi.example.com/n1",
             "publishedAt": "2026-12-15T10:00:00Z", "description": "Detalle", "source": {"name": "Medio"}},
            {"title": "Sin url", "url": ""},
        ]}
        session2 = FakeSession(lambda u, h, i: payload)
        statuses2: list = []
        findings2: list = []
        hits = ke.fetch_newsapi_news(make_client(tmp_path / "b", session=session2), cfg, [ent], plan, statuses2, findings2,
                                     since_dt=since_dt, now_dt=now_dt)
        assert len(hits) == 1 and hits[0]["source_name"] == "Medio"
        assert session2.calls[0]["headers"]["X-Api-Key"] == secret
        url = session2.calls[0]["url"]
        assert "from=2026-12-01T00%3A00%3A00Z" in url and "to=" not in url
        assert statuses2[-1]["status"] == "ok" and findings2 == []

        # Respuesta de error funcional -> unavailable + SOURCE_UNAVAILABLE
        session3 = FakeSession(lambda u, h, i: FakeResponse(200, json.dumps({"status": "error", "message": "clave invalida"})))
        statuses3: list = []
        findings3: list = []
        hits3 = ke.fetch_newsapi_news(make_client(tmp_path / "c", session=session3), cfg, [ent], plan, statuses3, findings3,
                                      since_dt=since_dt, now_dt=now_dt)
        assert hits3 == [] and statuses3[-1]["status"] == "unavailable"
        assert findings3 and findings3[0]["code"] == "SOURCE_UNAVAILABLE"
        assert secret not in json.dumps(statuses3) and secret not in json.dumps(findings3)

    def test_fetch_custom_feeds(self, tmp_path):
        cfg = _news_cfg()
        statuses: list = []
        findings: list = []
        client = make_client(tmp_path, session=FakeSession(None))
        assert ke.fetch_custom_feeds(client, cfg, statuses, findings) == []
        assert statuses[-1]["status"] == "skipped"

        cfg["news"]["custom_feeds"] = ["nota http invalida", {"url": "https://feeds.example.test/rss", "name": "Feed Test"}]
        session = FakeSession(lambda u, h, i: FakeResponse(200, RSS_XML))
        statuses2: list = []
        findings2: list = []
        items = ke.fetch_custom_feeds(make_client(tmp_path / "b", session=session), cfg, statuses2, findings2)
        assert len(items) == 1
        assert items[0]["feed_name"] == "Feed Test" and items[0]["url"] == "https://news.example.com/juan-1?utm_source=rss"
        assert items[0]["published_at"] == "2026-12-16T10:00:00Z"
        assert statuses2[-1]["status"] == "partial" and findings2 == []

        cfg["news"]["custom_feeds"] = ["https://feeds.example.test/rss"]
        statuses3: list = []
        findings3: list = []
        session3 = FakeSession(lambda u, h, i: FakeResponse(500, b"down"))
        assert ke.fetch_custom_feeds(make_client(tmp_path / "c", session=session3), cfg, statuses3, findings3) == []
        assert statuses3[-1]["status"] == "unavailable"
        assert [f["code"] for f in findings3] == ["SOURCE_UNAVAILABLE"]

    def test_screen_news_dedupe_dates_cap_and_unclassified(self, tmp_path):
        cfg = _news_cfg()
        cfg["news"]["max_hits_per_entity"] = 2
        ent = {"entity_id": "P01", "kind": "person", "name": "Juan Perez Garcia", "aliases": ["J. Perez"]}
        since_days = 30
        now_dt = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)

        def gdelt_payload():
            articles = [
                {"title": "Juan Perez Garcia condenado por blanqueo de capitales",
                 "url": "https://www.news.example.com/a1?utm_source=x", "seendate": "20261215T100000Z", "domain": "news.example.com"},
                {"title": "Juan Perez Garcia condenado por blanqueo de capitales",
                 "url": "https://news.example.com/a1?utm_source=y", "seendate": "20261215T100000Z", "domain": "news.example.com"},
                {"title": "Juan Perez Garcia antiguo caso de estafa",
                 "url": "https://news.example.com/old", "seendate": "20200101T000000Z"},
                {"title": "Juan Perez Garcia inaugura oficina",
                 "url": "https://news.example.com/low", "seendate": "20261214T000000Z"},
                {"title": "Juan Perez Garcia sin fecha",
                 "url": "https://news.example.com/nodate"},
            ]
            return {"articles": articles}

        session = FakeSession(lambda u, h, i: gdelt_payload())
        client = make_client(tmp_path, session=session)
        statuses: list = []
        findings: list = []
        news, summary = ke.screen_news(client, cfg, [ent], statuses, findings, since_days=since_days, now_dt=now_dt)
        e = news["P01"]
        assert e["raw_hits"] == 10
        assert e["unique_hits"] == 3
        assert e["dropped_old"] == 2 and e["dropped_duplicate"] == 5 and e["dropped_over_limit"] == 1
        assert e["returned_hits"] == 2 and len(e["items"]) == 2
        titles = [it["title"] for it in e["items"]]
        assert titles[0].startswith("Juan Perez Garcia condenado")
        assert titles[1] == "Juan Perez Garcia inaugura oficina"
        first = e["items"][0]
        assert first["news_id"] == "P01-N01" and first["category"] == "money_laundering" and first["severity"] == "critical"
        assert set(first["query_names"]) == {"Juan Perez Garcia", "J. Perez"}
        assert first["sources"] == ["gdelt"]
        low = e["items"][1]
        assert low["category"] == "unclassified" and low["severity"] == "low"
        assert summary["coverage_ok"] is True and summary["coverage_sources"] == ["gdelt"]
        assert summary["raw_hits"] == 10 and summary["items_total"] == 2
        assert len(summary["query_plan"]["P01"]) == 2
        assert len(session.calls) == 2

    def test_screen_news_disabled(self, tmp_path):
        cfg = _news_cfg()
        ent = {"entity_id": "P01", "kind": "person", "name": "Juan Perez Garcia", "aliases": []}
        statuses: list = []
        findings: list = []
        session = FakeSession(None)
        news, summary = ke.screen_news(make_client(tmp_path, session=session), cfg, [ent], statuses, findings,
                                       enabled_flag=False)
        assert news["P01"]["items"] == [] and summary["enabled"] is False and summary["coverage_ok"] is False
        assert {s["source"] for s in statuses} >= {"gdelt", "google_news_rss", "bing_news_rss", "newsapi", "custom_feeds"}
        assert all(s["status"] == "disabled" for s in statuses)
        assert session.calls == []


# ---------------------------------------------------------------------------
# Carga de configuracion
# ---------------------------------------------------------------------------

class TestConfig:
    def _clean_env(self, monkeypatch):
        for key in (
            "KYB_EDD_OPENSANCTIONS_KEY", "OPENSANCTIONS_API_KEY",
            "KYB_EDD_NEWSAPI_KEY", "NEWSAPI_KEY", "KYB_EDD_CONTACT",
        ):
            monkeypatch.delenv(key, raising=False)

    def test_default_is_deep_copy(self):
        cfg1 = ke.load_config(None)
        cfg2 = ke.load_config(None)
        cfg1["sources"]["watchlists"]["ofac_sdn"] = False
        cfg1["news"]["max_hits_per_entity"] = 1
        cfg1["endpoints"]["gleif"] = "https://cambio.test"
        assert cfg2["sources"]["watchlists"]["ofac_sdn"] is True
        assert cfg2["news"]["max_hits_per_entity"] == 40
        assert cfg2["endpoints"]["gleif"] == "https://api.gleif.org/api/v1"

    def test_merge_partial_endpoints_and_sections(self, tmp_path, monkeypatch):
        self._clean_env(monkeypatch)
        cfg_path = tmp_path / "config.json"
        cfg_path.write_text(json.dumps({
            "contact": "analista@example.org",
            "endpoints": {"gleif": "https://mirror.example.org/gleif"},
            "sources": {"news": {"gdelt": False}, "watchlists": {"local_files": ["a.csv"]}},
            "news": {"max_hits_per_entity": 7},
        }), encoding="utf-8")
        cfg = ke.load_config(str(cfg_path))
        assert cfg["endpoints"]["gleif"] == "https://mirror.example.org/gleif"
        assert cfg["endpoints"]["vies"] == "https://ec.europa.eu/taxation_customs/vies/rest-api"
        assert cfg["sources"]["news"]["gdelt"] is False
        assert cfg["sources"]["news"]["newsapi"] is True  # se conserva el valor por defecto
        assert cfg["sources"]["watchlists"]["ofac_sdn"] is True
        assert cfg["sources"]["watchlists"]["local_files"] == ["a.csv"]
        assert cfg["news"]["max_hits_per_entity"] == 7
        assert cfg["news"]["max_query_names_per_entity"] == 2
        assert cfg["contact"] == "analista@example.org"

    def test_env_keys_and_contact(self, tmp_path, monkeypatch):
        self._clean_env(monkeypatch)
        monkeypatch.setenv("OPENSANCTIONS_API_KEY", "os-generic")
        monkeypatch.setenv("KYB_EDD_OPENSANCTIONS_KEY", "os-specific")
        monkeypatch.setenv("NEWSAPI_KEY", "news-generic")
        monkeypatch.setenv("KYB_EDD_CONTACT", "env@example.org")
        cfg = ke.load_config(None)
        assert cfg["api_keys"]["opensanctions"] == "os-specific"
        assert cfg["api_keys"]["newsapi"] == "news-generic"
        assert cfg["contact"] == "env@example.org"

        # Un contacto explicito en config prevalece sobre la variable de entorno.
        cfg_path = tmp_path / "c.json"
        cfg_path.write_text(json.dumps({"contact": "config@example.org"}), encoding="utf-8")
        cfg2 = ke.load_config(str(cfg_path))
        assert cfg2["contact"] == "config@example.org"
        # Las claves de entorno siguen aplicandose.
        assert cfg2["api_keys"]["opensanctions"] == "os-specific"

    @pytest.mark.parametrize("payload", [
        {"endpoints": {"gleif": "ftp://invalido.example.org"}},
        {"endpoints": {"gleif": "no-url"}},
        {"endpoints": ["https://lista.no.permitida"]},
        {"sources": {"watchlists": []}},
        {"sources": ["no", "objeto"]},
        {"api_keys": "texto"},
    ])
    def test_invalid_config_payloads(self, tmp_path, payload):
        p = tmp_path / "bad.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.load_config(str(p))

    def test_invalid_config_files(self, tmp_path):
        with pytest.raises(ke.EddInputError):
            ke.load_config(str(tmp_path / "no_existe.json"))
        bad = tmp_path / "bad.json"
        bad.write_text("{no json", encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.load_config(str(bad))
        not_obj = tmp_path / "lista.json"
        not_obj.write_text("[1, 2]", encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.load_config(str(not_obj))


# ---------------------------------------------------------------------------
# Extraccion de entidades y resolucion de entrada
# ---------------------------------------------------------------------------

class TestEntityExtraction:
    def test_load_seed_entities_variants(self, tmp_path):
        seed_path = tmp_path / "seed.json"
        seed_path.write_text(json.dumps({
            "company": "Sociedad Principal S.L.",
            "companies": [
                {"name": "Sociedad Dos S.A.", "aliases": ["S2"], "identifiers": {"cif": "A12345678"},
                 "country": "es", "identifier_values": ["lei: 959800YEZQBZNN7WVG77"]},
            ],
            "persons": [
                {"name": "Juan Perez Garcia", "names": ["Juancho"], "aliases": ["J. Perez"],
                 "identifiers": "passport: AB123; dni 12345678Z", "roles": ["ADMIN"]},
            ],
            "directors": [
                {"nombre": "Maria Lopez Ruiz", "role": "DIRECTOR", "percentage": 25},
            ],
            "shareholders": [
                "Pedro Ruiz Soler",
                {"name": "Inversiones Beta S.A.", "percentage": 60, "company": "Sociedad Principal S.L."},
            ],
            "entities": [
                {"name": "Entidad Persona", "kind": "person", "aliases": "EP; E. Persona"},
                {"name": "Entidad Tercera S.L.", "kind": "company"},
            ],
        }), encoding="utf-8")
        seed = ke.load_seed_entities(seed_path)
        comps = {c["name"]: c for c in seed["companies"]}
        assert set(comps) == {"Sociedad Principal S.L.", "Sociedad Dos S.A.", "Inversiones Beta S.A.", "Entidad Tercera S.L."}
        dos = comps["Sociedad Dos S.A."]
        assert dos["country"] == "ES" and dos["aliases"] == ["S2"]
        assert {"type": "cif", "value": "A12345678"} in dos["identifiers"]
        assert {"type": "lei", "value": "959800YEZQBZNN7WVG77"} in dos["identifiers"]
        beta = comps["Inversiones Beta S.A."]
        assert beta["roles"] == [{"type": "shareholder", "company": "Sociedad Principal S.L.", "percentage": 60.0}]

        persons = {p["name"]: p for p in seed["persons"]}
        assert set(persons) == {"Juan Perez Garcia", "Maria Lopez Ruiz", "Pedro Ruiz Soler", "Entidad Persona"}
        juan = persons["Juan Perez Garcia"]
        assert set(juan["aliases"]) == {"J. Perez", "Juancho"}
        assert {"type": "passport", "value": "AB123"} in juan["identifiers"]
        assert any(r["type"] == "ADMIN" for r in juan["roles"])
        maria = persons["Maria Lopez Ruiz"]
        assert maria["roles"] == [{"type": "DIRECTOR", "company": "", "percentage": 25.0}]
        pedro = persons["Pedro Ruiz Soler"]
        assert {"type": "shareholder", "company": "", "percentage": None} in pedro["roles"]
        ent = persons["Entidad Persona"]
        assert set(ent["aliases"]) == {"EP", "E. Persona"}

    def test_load_seed_entities_list_and_errors(self, tmp_path):
        list_path = tmp_path / "lista.json"
        list_path.write_text(json.dumps([
            "Empresa Lista SL", {"name": "Persona Lista", "kind": "persona"}, 123, {"sin_nombre": "x"},
        ]), encoding="utf-8")
        seed = ke.load_seed_entities(list_path)
        assert [c["name"] for c in seed["companies"]] == ["Empresa Lista SL"]
        assert [p["name"] for p in seed["persons"]] == ["Persona Lista"]

        for name, content in (("bad.json", "{no"), ("vacio.json", "{}"), ("escalar.json", "5")):
            p = tmp_path / name
            p.write_text(content, encoding="utf-8")
            with pytest.raises(ke.EddInputError):
                ke.load_seed_entities(p)
        with pytest.raises(ke.EddInputError):
            ke.load_seed_entities(tmp_path / "missing.json")

    def test_extract_entities_from_bundle(self):
        bundle = make_bundle()
        extracted = ke.extract_entities_from_bundle(bundle)
        comps = {c["name"]: c for c in extracted["companies"]}
        c1 = comps["Construcciones Ejemplo S.L."]
        assert c1["aliases"] == ["Construcciones Ejemplo"]
        assert {"type": "cif", "value": "B12345674"} in c1["identifiers"]
        assert c1["source_files"] == ["ficha.txt"]
        persons = {p["name"]: p for p in extracted["persons"]}
        juan = persons["Juan Perez Garcia"]
        assert "J. Perez" in juan["aliases"]
        assert juan["roles"] == [{"type": "OWNS", "company": "Construcciones Ejemplo S.L.", "percentage": 60.0}]
        assert persons["Maria Lopez Ruiz"]["roles"][0]["type"] == "DIRECTOR"

    def test_extract_unlinked_cif_heuristic(self):
        bundle = {
            "entities": {
                "companies": [{"entity_id": "c1", "key": "alpha sl", "name": "Alpha S.L.", "aliases": []}],
                "persons": [],
                "identifiers": [
                    {"identifier_id": "i1", "type": "cif", "value": "B12345674", "linked_companies": [],
                     "documents": ["D01"], "source_files": ["ficha.txt"]},
                ],
            },
        }
        c = ke.extract_entities_from_bundle(bundle)["companies"][0]
        assert c["identifiers"] == [{"type": "cif", "value": "B12345674", "inferred": True}]
        assert any("no vinculado" in n and "verificar" in n for n in c["notes"])

        # Dos identificadores sueltos: no se asigna ninguno (evita atribucion erronea).
        bundle2 = {
            "entities": {
                "companies": [{"entity_id": "c1", "key": "alpha sl", "name": "Alpha S.L.", "aliases": []}],
                "persons": [],
                "identifiers": [
                    {"type": "cif", "value": "B12345674", "linked_companies": []},
                    {"type": "cif", "value": "B87654321", "linked_companies": []},
                ],
            },
        }
        c2 = ke.extract_entities_from_bundle(bundle2)["companies"][0]
        assert c2["identifiers"] == [] and c2["notes"] == []

        # Si la primera sociedad ya tiene identificador, no se infiere nada.
        bundle3 = {
            "entities": {
                "companies": [{"entity_id": "c1", "key": "alpha sl", "name": "Alpha S.L.", "aliases": [],
                               "identifiers": [{"type": "cif", "value": "B99999999"}]}],
                "persons": [],
                "identifiers": [{"type": "cif", "value": "B12345674", "linked_companies": []}],
            },
        }
        c3 = ke.extract_entities_from_bundle(bundle3)["companies"][0]
        assert c3["identifiers"] == [{"type": "cif", "value": "B99999999"}]

    def test_bundle_file_redacted_and_invalid(self, tmp_path):
        redacted = make_bundle(redacted=True)
        p = tmp_path / "redacted.json"
        p.write_text(json.dumps(redacted), encoding="utf-8")
        with pytest.raises(ke.EddInputError) as exc:
            ke.load_bundle_file(p)
        assert "redact" in str(exc.value).lower() or "anonim" in str(exc.value).lower()
        redacted["integrity"] = {"redacted_pii_input": True}
        p.write_text(json.dumps(redacted), encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.load_bundle_file(p)
        for name, content in (("bad.json", "{x"), ("sin_entities.json", "{\"a\": 1}"), ("lista.json", "[]")):
            q = tmp_path / name
            q.write_text(content, encoding="utf-8")
            with pytest.raises(ke.EddInputError):
                ke.load_bundle_file(q)

    def test_prepare_entities_bundle_and_caps(self, tmp_path):
        bundle_path = tmp_path / "analysis_bundle.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        out = tmp_path / "out"
        prepared = ke.prepare_entities(bundle_path, out)
        assert prepared["pipeline"]["mode"] == "analysis_bundle_file"
        assert [c["entity_id"] for c in prepared["companies"]] == ["C01", "C02"]
        assert [p["entity_id"] for p in prepared["persons"]] == ["P01", "P02"]
        assert prepared["bundle_info"]["documents_total"] == 1
        assert prepared["warnings"] == [] and prepared["truncated"] == {"companies": 0, "persons": 0}

        prepared_cap = ke.prepare_entities(bundle_path, out, max_companies=1, max_persons=1)
        assert len(prepared_cap["companies"]) == 1 and len(prepared_cap["persons"]) == 1
        assert prepared_cap["truncated"] == {"companies": 1, "persons": 1}
        assert prepared_cap["warnings"] and "truncada" in prepared_cap["warnings"][0]

    def test_prepare_entities_analysis_dir_and_seed_merge(self, tmp_path):
        ana_dir = tmp_path / "ana"
        ana_dir.mkdir()
        (ana_dir / "analysis_bundle.json").write_text(json.dumps(make_bundle()), encoding="utf-8")
        (ana_dir / "analysis_manifest.json").write_text("{}", encoding="utf-8")
        seed = tmp_path / "seed.json"
        seed.write_text(json.dumps({
            "companies": [
                {"name": "Construcciones Ejemplo SL", "identifiers": {"cif": "B12345674"}},
                {"name": "Nueva Sociedad S.A.", "country": "pt"},
            ],
            "persons": [
                {"name": "Juan Perez Garcia", "aliases": ["Juancho"]},
                {"name": "Ana Nueva Directora", "roles": ["DIRECTOR"]},
            ],
        }), encoding="utf-8")
        out = tmp_path / "out"
        prepared = ke.prepare_entities(ana_dir, out, entities_file=str(seed), company_override="Sociedad Override S.L.")
        assert prepared["pipeline"]["mode"] == "analysis_output_dir"
        comps = {c["name"]: c for c in prepared["companies"]}
        assert list(comps)[:2] == ["Construcciones Ejemplo S.L.", "Inversiones Beta S.A."]
        # El seed con el mismo nombre normalizado se fusiona en C01 y aporta origen 'seed'.
        c1 = comps["Construcciones Ejemplo S.L."]
        assert c1["entity_id"] == "C01" and set(c1["sources"]) == {"bundle", "seed"}
        assert "Construcciones Ejemplo SL" in c1["aliases"]
        assert "Nueva Sociedad S.A." in comps and "Sociedad Override S.L." in comps
        persons = {p["name"]: p for p in prepared["persons"]}
        assert persons["Juan Perez Garcia"]["entity_id"] == "P01"
        assert "Juancho" in persons["Juan Perez Garcia"]["aliases"]
        assert set(persons["Juan Perez Garcia"]["sources"]) == {"bundle", "seed"}
        assert "Ana Nueva Directora" in persons
        assert len(prepared["all_entities"]) == len(prepared["companies"]) + len(prepared["persons"])

    def test_prepare_entities_input_errors(self, tmp_path):
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(tmp_path / "no_existe", tmp_path / "out")
        bad_ext = tmp_path / "malware.exe"
        bad_ext.write_bytes(b"MZ")
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(bad_ext, tmp_path / "out")
        empty_dir = tmp_path / "vacia"
        empty_dir.mkdir()
        (empty_dir / "notas.xyz").write_text("no soportado", encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(empty_dir, tmp_path / "out")
        # Bundle anonimizado rechazado por prepare_entities
        red = tmp_path / "red.json"
        red.write_text(json.dumps(make_bundle(redacted=True)), encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(red, tmp_path / "out")
        # --entities invalido
        bad_seed = tmp_path / "seed.json"
        bad_seed.write_text("{}", encoding="utf-8")
        bundle_path = tmp_path / "b.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(bundle_path, tmp_path / "out", entities_file=str(bad_seed))
        # --company vacio
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(bundle_path, tmp_path / "out", company_override="   ")

    @pytest.mark.skipif(kp is None, reason="modulo opcional kyb_preprocess no presente en este repo")
    def test_prepare_entities_raw_document_pipeline(self, tmp_path, monkeypatch):
        # MarkItDown falso y determinista para el documento de texto.
        class FakeResult:
            def __init__(self, text):
                self.text_content = text

        class FakeMarkItDown:
            def convert(self, path):
                p = Path(path)
                if p.suffix.lower() == ".pdf":
                    return FakeResult("")
                return FakeResult(p.read_text(encoding="utf-8"))

        monkeypatch.setattr(kp, "MarkItDown", lambda: FakeMarkItDown())
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "ficha.txt").write_text(
            "Escritura de constitucion\n"
            "Alpha S.L. CIF B12345674\n"
            "Domicilio social en Madrid\n"
            "Administrador unico Juan Perez\n"
            "Juan Perez posee 60% de Alpha S.L.\n",
            encoding="utf-8",
        )
        out = tmp_path / "out"
        prepared = ke.prepare_entities(docs, out)
        assert prepared["pipeline"]["mode"] == "raw_documents"
        assert prepared["pipeline"]["staged_input"] is True
        assert (out / "pipeline" / "preprocess" / "batch_manifest.json").is_file()
        assert (out / "pipeline" / "analysis" / "analysis_bundle.json").is_file()
        assert any("alpha" in c["name"].lower() for c in prepared["companies"])
        assert any("juan" in p["name"].lower() for p in prepared["persons"])

        # La salida de kyb_preprocess tambien se acepta como entrada (modo preprocess_output).
        pp_out = tmp_path / "pp"
        rc = kp.main(["--input", str(docs), "--output", str(pp_out)])
        assert rc == 0
        prepared2 = ke.prepare_entities(pp_out, tmp_path / "out2")
        assert prepared2["pipeline"]["mode"] == "preprocess_output"
        assert any("alpha" in c["name"].lower() for c in prepared2["companies"])

        # Salida de preprocesado anonimizada: rechazada.
        pp_red = tmp_path / "pp_red"
        rc = kp.main(["--input", str(docs), "--output", str(pp_red), "--redact-pii"])
        assert rc == 0
        with pytest.raises(ke.EddInputError):
            ke.prepare_entities(pp_red, tmp_path / "out3")

        # Documento individual soportado.
        single = tmp_path / "ficha_single.txt"
        single.write_text((docs / "ficha.txt").read_text(encoding="utf-8"), encoding="utf-8")
        prepared3 = ke.prepare_entities(single, tmp_path / "out4")
        assert prepared3["pipeline"]["mode"] == "raw_documents"
        assert any("alpha" in c["name"].lower() for c in prepared3["companies"])


# ---------------------------------------------------------------------------
# Carga de watchlists (oficiales + locales)
# ---------------------------------------------------------------------------

def _official_cfg():
    cfg = ke.load_config(None)
    cfg["sources"]["watchlists"].update({
        "ofac_sdn": True, "un_sc": True, "uk_ofsi": True, "eu_fsf": True,
        "opensanctions": False, "local_files": [],
    })
    cfg["endpoints"].update({
        "ofac_sdn": "https://fake.test/ofac_sdn.csv",
        "ofac_alt": "https://fake.test/ofac_alt.csv",
        "ofac_add": "https://fake.test/ofac_add.csv",
        "un_sc": "https://fake.test/un_sc.xml",
        "uk_ofsi": "https://fake.test/uk_ofsi.csv",
        "eu_fsf": "https://fake.test/eu_fsf.xml",
    })
    return cfg


def _official_handler(url, headers, idx):
    if url.startswith("https://fake.test/ofac_sdn.csv"):
        return FakeResponse(200, SDN_CSV, {"Content-Type": "text/csv"})
    if url.startswith("https://fake.test/ofac_alt.csv"):
        return FakeResponse(200, ALT_CSV)
    if url.startswith("https://fake.test/ofac_add.csv"):
        return FakeResponse(200, ADD_CSV)
    if url.startswith("https://fake.test/un_sc.xml"):
        return FakeResponse(200, UN_XML, {"Content-Type": "application/xml"})
    if url.startswith("https://fake.test/uk_ofsi.csv"):
        return FakeResponse(200, _uk_csv_bytes())
    if url.startswith("https://fake.test/eu_fsf.xml"):
        return FakeResponse(200, EU_XML)
    return FakeResponse(404, b"no")


class TestLoadWatchlists:
    def test_load_all_official_sources(self, tmp_path):
        cfg = _official_cfg()
        statuses: list = []
        session = FakeSession(_official_handler)
        entries, findings, summary = ke.load_watchlists(make_client(tmp_path, session=session), cfg, statuses)
        assert findings == []
        st = {s["source"]: s for s in statuses}
        assert set(st) == {"ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf", "local_watchlist"}
        assert all(st[k]["status"] == "ok" for k in ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf"))
        assert st["local_watchlist"]["status"] == "skipped"
        assert st["ofac_sdn"]["items"] == len(ke.parse_ofac_sdn(SDN_CSV, ALT_CSV, ADD_CSV))
        assert st["un_sc"]["items"] == 2 and st["uk_ofsi"]["items"] == 3 and st["eu_fsf"]["items"] == 2
        assert len(entries) == st["ofac_sdn"]["items"] + 2 + 3 + 2
        assert summary["entries_by_source"]["eu_fsf"] == 2
        assert set(summary["sources_ok"]) == {"ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf"}
        assert len(session.calls) == 6

        # Segunda ejecucion: todo desde cache, sin nuevas llamadas de red.
        statuses2: list = []
        entries2, findings2, _ = ke.load_watchlists(make_client(tmp_path, session=FakeSession(None)), cfg, statuses2)
        assert len(entries2) == len(entries) and findings2 == []
        assert all(s["from_cache"] for s in statuses2 if s["status"] in ("ok", "partial"))

    def test_partial_ofac_and_unavailable_sources(self, tmp_path):
        cfg = _official_cfg()

        def handler(url, headers, idx):
            if "ofac_sdn" in url:
                return FakeResponse(200, SDN_CSV)
            if "un_sc" in url or "eu_fsf" in url or "uk_ofsi" in url:
                # Pagina HTML de error/bloqueo en lugar del formato esperado
                return FakeResponse(200, b"<html><body>Server temporarily unavailable</body></html>")
            return FakeResponse(404, b"")
        statuses: list = []
        entries, findings, summary = ke.load_watchlists(make_client(tmp_path, session=FakeSession(handler)), cfg, statuses)
        st = {s["source"]: s for s in statuses}
        assert st["ofac_sdn"]["status"] == "partial"  # falta ALT/ADD
        assert st["un_sc"]["status"] == "unavailable"
        assert st["uk_ofsi"]["status"] == "unavailable"
        assert st["eu_fsf"]["status"] == "unavailable"
        assert st["ofac_sdn"]["items"] == len(entries) > 0
        assert len([f for f in findings if f["code"] == "SOURCE_UNAVAILABLE"]) == 3
        assert summary["sources_ok"] == [] and summary["entries_by_source"].get("ofac_sdn", 0) > 0

    def test_local_watchlists_and_disabled(self, tmp_path):
        local = tmp_path / "pep.csv"
        local.write_text(
            "name,aliases,country,entity_type,list_type,identifiers,date_of_birth,remarks,reference\n"
            "Juan Perez Garcia,J. Perez,ES,person,PEP,passport: AB123,01/01/1960,Nota PEP,PEP-1\n",
            encoding="utf-8",
        )
        cfg = _official_cfg()
        for key in ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf"):
            cfg["sources"]["watchlists"][key] = False
        cfg["sources"]["watchlists"]["local_files"] = [str(local), str(tmp_path / "missing.csv")]
        statuses: list = []
        entries, findings, summary = ke.load_watchlists(make_client(tmp_path, session=FakeSession(None)), cfg, statuses)
        st = {s["source"]: s for s in statuses}
        assert len(entries) == 1 and entries[0]["source"] == "local:pep" and entries[0]["list_type"] == "pep"
        assert st["local:pep"]["status"] == "ok" and st["local:pep"]["items"] == 1
        assert st["local:missing"]["status"] == "unavailable"
        assert [f["code"] for f in findings] == ["SOURCE_UNAVAILABLE"]
        assert st["ofac_sdn"]["status"] == "disabled" and st["eu_fsf"]["status"] == "disabled"
        assert summary["local_files_checked"] == 2

        statuses2: list = []
        entries2, findings2, summary2 = ke.load_watchlists(
            make_client(tmp_path, session=FakeSession(None)), cfg, statuses2, enabled_flag=False)
        assert entries2 == [] and findings2 == []
        assert all(s["status"] == "disabled" for s in statuses2)
        assert {s["source"] for s in statuses2} == {"ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf", "opensanctions", "local_watchlist"}
        assert summary2["sources_enabled"] == []


# ---------------------------------------------------------------------------
# Puntuacion, cribado global, informes y CLI
# ---------------------------------------------------------------------------

def _un_xml_with_entity(name: str) -> bytes:
    return (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<CONSOLIDATED_LIST xmlns=\"http://www.un.org/scsanctions\"><ENTITIES><ENTITY>"
        "<DATAID>UN-TEST-1</DATAID>"
        f"<FIRST_NAME>{name}</FIRST_NAME>"
        "<UN_LIST_TYPE>TEST</UN_LIST_TYPE><REFERENCE_NUMBER>TEST.001</REFERENCE_NUMBER>"
        "<COMMENTS1>Entidad de prueba</COMMENTS1>"
        "</ENTITY></ENTITIES></CONSOLIDATED_LIST>"
    ).encode()


class TestScoring:
    def test_risk_level_boundaries(self):
        assert ke.risk_level_from_score(70) == "critical"
        assert ke.risk_level_from_score(69.9) == "high"
        assert ke.risk_level_from_score(40) == "high"
        assert ke.risk_level_from_score(39.9) == "medium"
        assert ke.risk_level_from_score(20) == "medium"
        assert ke.risk_level_from_score(19.9) == "low"
        assert ke.risk_level_from_score(-5) == "low"
        assert ke.risk_level_from_score("no-numero") == "low"

    def test_watchlist_points_and_primary_type(self):
        assert ke.watchlist_base_points("sanctions") == 90.0
        assert ke.watchlist_base_points("pep") == 55.0
        assert ke.watchlist_base_points("debarment") == 45.0
        assert ke.watchlist_base_points("wanted") == 45.0
        assert ke.watchlist_base_points("watchlist") == 35.0
        assert ke.watchlist_finding_code("sanctions") == "SANCTIONS_POTENTIAL_MATCH"
        assert ke.watchlist_finding_code("pep") == "PEP_POTENTIAL_MATCH"
        assert ke.watchlist_finding_code("debarment") == "WATCHLIST_POTENTIAL_MATCH"
        base = {"entry": {"primary_name": "X"}, "list_type": "watchlist"}
        assert ke.watchlist_match_points({**base, "match_type": "exact"}) == 35.0
        assert ke.watchlist_match_points({**base, "match_type": "strong"}) == 29.8
        assert ke.watchlist_match_points({**base, "match_type": "partial"}) == 22.8
        assert ke.watchlist_match_points({**base, "match_type": "api_result", "match_score": 90}) == 31.5
        assert ke.watchlist_match_points({**base, "match_type": "api_result", "match_score": 10}) == 17.5
        assert ke.watchlist_match_points({**base, "match_type": "partial", "identifier_match": True}) == 35.0
        # prioridad sanciones > pep > debarment > wanted > watchlist
        assert ke.match_primary_list_type({"list_types": ["watchlist", "pep", "sanctions"], "list_type": "watchlist"}) == "sanctions"
        assert ke.match_primary_list_type({"list_types": ["wanted", "debarment"], "list_type": "wanted"}) == "debarment"
        assert ke.match_primary_list_type({"list_type": "pep"}) == "pep"

    def test_build_watchlist_finding_details(self):
        match = {
            "source": "ofac_sdn", "list_type": "sanctions", "list_types": ["sanctions", "pep"],
            "match_score": 100.0, "match_type": "exact", "matched_name": "ACME SANCTIONS SL",
            "identifier_match": False, "matched_alias": False, "homonym_risk": "medium",
            "entry": {
                "primary_name": "ACME SANCTIONS SL", "aliases": ["ACME ALT"], "countries": ["CUBA"],
                "dates_of_birth": [], "identifiers": [{"type": "cif", "value": "B12345674"}],
                "programs": ["CUBA"], "remarks": "Sancionada", "reference": "1001",
                "url": "https://example.org/1001", "entity_type": "company",
            },
            "topics": ["role.pep"], "datasets": ["us_ofac_sdn"],
        }
        entity = {"entity_id": "C01", "name": "Acme Sanctions S.L.", "kind": "company", "aliases": ["Acme"], "identifiers": []}
        f = ke.build_watchlist_finding(entity, match, retrieved_at="2026-12-17T00:00:00Z")
        assert f["code"] == "SANCTIONS_POTENTIAL_MATCH" and f["severity"] == "critical"
        assert f["classification"] == "watchlist_match" and f["entity_id"] == "C01"
        assert "Posible coincidencia" in f["summary"] and "sanciones" in f["summary"]
        d = f["details"]
        assert d["points"] == 90.0 and d["list_type"] == "sanctions"
        assert d["opensanctions_topics"] == ["role.pep"] and d["opensanctions_datasets"] == ["us_ofac_sdn"]
        assert d["entry_reference"] == "1001" and d["entry_programs"] == ["CUBA"]
        assert f["requires_human_review"] is True


class TestRunScreeningAndReports:
    def _full_cfg(self):
        cfg = ke.load_config(None)
        cfg["sources"]["watchlists"].update({
            "ofac_sdn": False, "un_sc": True, "uk_ofsi": False, "eu_fsf": False,
            "opensanctions": False, "local_files": [],
        })
        cfg["sources"]["news"].update({
            "gdelt": True, "newsapi": False, "google_news_rss": False, "bing_news_rss": False,
        })
        cfg["sources"]["registry"].update({"gleif": True, "vies": True})
        cfg["endpoints"].update({
            "un_sc": "https://fake.test/un_sc.xml",
            "gdelt": "https://fake.test/gdelt",
            "gleif": "https://fake.test/gleif",
            "vies": "https://fake.test/vies",
        })
        cfg["contact"] = "edd@example.org"
        cfg["news"]["gdelt_max_query_chars"] = 2000  # una sola consulta por nombre
        return cfg

    def _full_handler(self):
        un_xml = _un_xml_with_entity("CONSTRUCCIONES EJEMPLO SL")
        gdelt = {
            "articles": [
                {"title": "Construcciones Ejemplo S.L. condenada por blanqueo de capitales | <script>alert(1)</script>",
                 "url": "https://www.news.example.com/a1?utm_source=x", "seendate": "20261215T100000Z",
                 "domain": "news.example.com", "language": "Spanish"},
                {"title": "Construcciones Ejemplo S.L. condenada por blanqueo de capitales",
                 "url": "https://news.example.com/a1?utm_source=y", "seendate": "20261215T100000Z",
                 "domain": "news.example.com"},
                {"title": "Construcciones Ejemplo S.L. abre una delegacion",
                 "url": "https://news.example.com/a2", "seendate": "20261216T090000Z", "domain": "news.example.com"},
                {"title": "Construcciones Ejemplo S.L. caso muy antiguo de estafa",
                 "url": "https://news.example.com/old", "seendate": "20200101T000000Z", "domain": "news.example.com"},
            ]
        }

        def handler(url, headers, idx):
            if "fake.test/un_sc.xml" in url:
                return FakeResponse(200, un_xml, {"Content-Type": "application/xml"})
            if "fake.test/gdelt" in url:
                # GDELT devuelve solo resultados de la consulta de la sociedad C01.
                if "Construcciones" in url:
                    return {"articles": gdelt["articles"]}
                return {"articles": []}
            if "fake.test/gleif" in url:
                return {"data": []}
            if "fake.test/vies" in url:
                return {"isValid": True, "name": "CONSTRUCCIONES EJEMPLO SL", "address": "Madrid",
                        "userError": "", "requestDate": "2026-12-17T00:00:00Z"}
            return FakeResponse(404, b"no")
        return handler

    def test_run_screening_complete_scoring_and_findings(self, tmp_path):
        cfg = self._full_cfg()
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        out = tmp_path / "out"
        prepared = ke.prepare_entities(bundle_path, out)
        now_dt = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
        session = FakeSession(self._full_handler())
        screening = ke.run_screening(
            make_client(tmp_path / "cache", session=session), cfg, prepared,
            since_days=30, now_dt=now_dt,
        )
        assert screening["generated_at"] == "2026-12-17T12:00:00Z"
        cov = screening["coverage"]
        assert cov["screening_complete"] is True and cov["watchlist_coverage_ok"] is True
        assert cov["news_coverage_ok"] is True
        assert cov["official_watchlist_sources_ok"] == ["un_sc"] and cov["news_sources_ok"] == ["gdelt"]

        overall = screening["overall"]
        assert overall["risk_score"] == 100.0 and overall["risk_level"] == "critical"
        assert overall["screening_complete"] is True
        assert overall["entities_total"] == 4 and overall["requires_human_review"] is True

        by_id = {e["entity_id"]: e for e in screening["entities"]}
        c1 = by_id["C01"]
        assert c1["risk_score"] == 100.0 and c1["risk_level"] == "critical"
        assert c1["score_breakdown"] == {"watchlist": 90.0, "adverse_media": 50.0, "registry": 0.0, "raw_total": 140.0, "capped_total": 100.0}
        assert len(c1["watchlist_matches"]) == 1
        wm = c1["watchlist_matches"][0]
        assert wm["finding_code"] == "SANCTIONS_POTENTIAL_MATCH" and wm["match_score"] == 100.0
        adv = c1["adverse_media"]
        assert adv["raw_hits"] == 4 and adv["unique_hits"] == 2 and adv["returned_hits"] == 2
        assert adv["dropped_old"] == 1 and adv["dropped_duplicate"] == 1
        assert adv["severity_counts"] == {"critical": 1, "high": 0, "medium": 0, "low": 1}
        titles = [it["title"] for it in adv["items"]]
        assert titles[0].startswith("Construcciones Ejemplo S.L. condenada")
        assert "<script>" not in titles[0] and "alert(1)" not in titles[0]
        assert "|" in titles[0]
        assert adv["items"][0]["category"] == "money_laundering" and adv["items"][0]["severity"] == "critical"
        assert adv["items"][1]["category"] == "unclassified" and adv["items"][1]["severity"] == "low"
        # La fuente mas especifica (dominio de la noticia) se conserva; sin duplicados.
        assert adv["items"][0]["sources"] == ["gdelt"]
        assert c1["registry"]["gleif"]["status"] == "checked"
        assert c1["registry"]["vies"]["status"] == "valid"

        # C02 no tiene noticias ni sanciones; GLEIF sin coincidencias es informativo.
        c2 = by_id["C02"]
        assert c2["risk_score"] == 0.0 and c2["risk_level"] == "low"
        assert any(f["code"] == "GLEIF_NO_MATCH" for f in screening["findings"] if f.get("entity_id") == "C02")

        codes = [f["code"] for f in screening["findings"]]
        assert "SANCTIONS_POTENTIAL_MATCH" in codes and "ADVERSE_MEDIA_HITS" in codes and "VAT_VALID" in codes
        assert "SCREENING_INCOMPLETE" not in codes
        assert screening["findings"][0]["severity"] == "critical"  # orden por severidad
        assert [f["finding_id"] for f in screening["findings"]][:3] == ["F001", "F002", "F003"]
        assert overall["finding_codes"]
        assert overall["top_entities"][0]["entity_id"] == "C01"
        assert screening["summary"]["news"]["raw_hits"] == 4
        assert screening["summary"]["registry"]["companies_checked"] == 2

        # Informe JSON/MD/CSV + manifiesto con hashes verificables.
        flags = {"offline": False, "refresh": False, "no_watchlists": False, "no_news": False,
                 "no_registry": False, "since_days": 30}
        report = ke.build_report(prepared, screening, cfg, input_path=str(bundle_path),
                                 output_dir=str(out), cache_dir=str(tmp_path / "cache"), flags=flags)
        assert report["report_version"] == ke.EDD_VERSION
        assert report["legal_notice"] == ke.LEGAL_NOTICE
        assert report["options"]["news_enabled"] is True and report["options"]["since_days"] == 30
        assert report["options"]["contact_configured"] is True
        manifest = ke.write_reports(report, out, cache_dir=tmp_path / "cache")
        for name in ("edd_report.json", "edd_report.md", "edd_findings.csv", "edd_manifest.json"):
            assert (out / name).is_file()
        files_meta = {m["name"]: m for m in manifest["files"]}
        assert set(files_meta) == {"edd_report.json", "edd_report.md", "edd_findings.csv"}
        for name, meta in files_meta.items():
            data = (out / name).read_bytes()
            assert meta["bytes"] == len(data)
            assert meta["sha256"] == hashlib.sha256(data).hexdigest()
        report_json = json.loads((out / "edd_report.json").read_text(encoding="utf-8"))
        assert report_json["overall"]["risk_level"] == "critical"
        assert report_json["paths"]["cache_dir"] == str(tmp_path / "cache")
        disk_manifest = json.loads((out / "edd_manifest.json").read_text(encoding="utf-8"))
        assert disk_manifest["counts"] == manifest["counts"]
        assert disk_manifest["counts"]["entities"] == 4 and disk_manifest["counts"]["findings"] == len(screening["findings"])
        assert disk_manifest["counts"]["sources_ok"] >= 2
        assert "PII" in disk_manifest["cache"]["contains_pii_notice"]

        md = (out / "edd_report.md").read_text(encoding="utf-8")
        for heading in ("# Informe OSINT", "## 1. Resumen ejecutivo", "## 2. Alcance", "## 3. Cobertura",
                        "## 4. Hallazgos", "## 5. Detalle por entidad", "## 6. Metodologia", "## 7. Aviso legal"):
            assert heading in md
        assert "<script>" not in md and "alert(1)" not in md
        assert "\\|" in md  # pipe escapado en tabla markdown
        assert "Construcciones Ejemplo S.L." in md
        assert "SANCTIONS_POTENTIAL_MATCH" in md and "ADVERSE_MEDIA_HITS" in md

        rows = list(csv.DictReader(io.StringIO((out / "edd_findings.csv").read_text(encoding="utf-8"))))
        assert len(rows) == len(screening["findings"])
        assert list(rows[0].keys()) == ke.FINDINGS_CSV_COLUMNS
        assert all(r["finding_id"].startswith("F") for r in rows)
        for r in rows:
            details = json.loads(r["details_json"])
            assert isinstance(details, dict)
        assert any(r["code"] == "SANCTIONS_POTENTIAL_MATCH" and r["entity_id"] == "C01" for r in rows)

    def test_run_screening_incomplete_coverage_undetermined(self, tmp_path):
        cfg = _official_cfg()
        cfg["sources"]["watchlists"].update({"local_files": []})
        cfg["sources"]["news"].update({"gdelt": False, "newsapi": False, "google_news_rss": False, "bing_news_rss": False})
        cfg["sources"]["registry"].update({"gleif": False, "vies": False})
        # Todas las fuentes oficiales caen (HTTP 500)
        session = FakeSession(lambda u, h, i: FakeResponse(500, b"down"))
        prepared = prepare_from_bundle(make_bundle())
        screening = ke.run_screening(
            make_client(tmp_path, session=session), cfg, prepared,
            since_days=30, now_dt=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        )
        overall = screening["overall"]
        assert overall["screening_complete"] is False
        assert overall["risk_level"] == "undetermined"
        assert overall["risk_score"] == 0.0
        assert "indeterminado" in overall["risk_level_label"]
        cov = screening["coverage"]
        assert cov["screening_complete"] is False and cov["watchlist_coverage_ok"] is False
        assert cov["news_coverage_ok"] is False
        codes = [f["code"] for f in screening["findings"]]
        assert codes.count("SOURCE_UNAVAILABLE") >= 4
        assert "SCREENING_INCOMPLETE" in codes
        assert "GLEIF_NO_MATCH" not in codes
        st = {s["source"]: s for s in screening["sources"]}
        assert st["gdelt"]["status"] == "disabled" and st["gleif"]["status"] == "disabled"
        assert st["ofac_sdn"]["status"] == "unavailable" and st["un_sc"]["status"] == "unavailable"

    def test_run_screening_disabled_all_sources(self, tmp_path):
        cfg = load_config_safe()
        prepared = prepare_from_bundle(make_bundle())
        session = FakeSession(None)
        screening = ke.run_screening(
            make_client(tmp_path, session=session), cfg, prepared,
            enabled_watchlists=False, enabled_news=False, enabled_registry=False,
            now_dt=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        )
        assert session.calls == []
        assert screening["overall"]["risk_level"] == "undetermined"
        assert screening["overall"]["screening_complete"] is False
        assert all(e["risk_score"] == 0.0 for e in screening["entities"])
        codes = [f["code"] for f in screening["findings"]]
        assert codes.count("SCREENING_INCOMPLETE") == 1
        assert not any(f["severity"] in ("critical", "high") for f in screening["findings"])
        assert "SCREENING_INCOMPLETE" in codes

    def test_run_screening_unclassified_news_only_incomplete(self, tmp_path):
        # Cobertura de noticias OK pero sin watchlist oficial -> cobertura incompleta.
        # Noticias low (5 puntos) < 40 => nivel global indeterminado.
        cfg = load_config_safe()
        for key in ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf", "opensanctions"):
            cfg["sources"]["watchlists"][key] = False
        cfg["sources"]["news"].update({"gdelt": True, "newsapi": False, "google_news_rss": False, "bing_news_rss": False})
        cfg["sources"]["registry"].update({"gleif": False, "vies": False})
        cfg["endpoints"]["gdelt"] = "https://fake.test/gdelt"
        payload = {"articles": [{
            "title": "Construcciones Ejemplo S.L. inaugura nueva sede",
            "url": "https://news.example.com/nota", "seendate": "20261216T090000Z", "domain": "news.example.com",
        }]}

        def handler(url, headers, idx):
            return payload if "Construcciones" in url else {"articles": []}

        prepared = prepare_from_bundle(make_bundle())
        screening = ke.run_screening(
            make_client(tmp_path, session=FakeSession(handler)), cfg, prepared,
            since_days=30, now_dt=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        )
        c1 = {e["entity_id"]: e for e in screening["entities"]}["C01"]
        assert c1["score_breakdown"]["adverse_media"] == 5.0
        assert c1["risk_score"] == 5.0
        assert screening["coverage"]["news_coverage_ok"] is True
        assert screening["coverage"]["watchlist_coverage_ok"] is False
        assert screening["overall"]["risk_level"] == "undetermined"
        assert "SCREENING_INCOMPLETE" in [f["code"] for f in screening["findings"]]


def load_config_safe() -> dict:
    """Config por defecto con endpoints/estado limpios para pruebas (sin red)."""
    cfg = ke.load_config(None)
    for key in ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf", "opensanctions"):
        cfg["sources"]["watchlists"][key] = False
    cfg["sources"]["watchlists"]["local_files"] = []
    cfg["sources"]["news"].update({"gdelt": False, "newsapi": False, "google_news_rss": False, "bing_news_rss": False})
    cfg["sources"]["registry"].update({"gleif": False, "vies": False})
    return cfg


class TestCliMain:
    def test_main_end_to_end_bundle_fake_network(self, tmp_path, monkeypatch, capsys):
        # Config: solo UN SC + GDELT + OpenSanctions (sin resultados) + claves que no deben filtrarse.
        cfg_data = {
            "contact": "edd@example.org",
            "api_keys": {"opensanctions": "OS-SECRET-XYZ-123", "newsapi": "NEWS-SECRET-XYZ-456"},
            "endpoints": {
                "ofac_sdn": "https://fake.test/ofac_sdn.csv",
                "ofac_alt": "https://fake.test/ofac_alt.csv",
                "ofac_add": "https://fake.test/ofac_add.csv",
                "un_sc": "https://fake.test/un_sc.xml",
                "uk_ofsi": "https://fake.test/uk_ofsi.csv",
                "eu_fsf": "https://fake.test/eu_fsf.xml",
                "gleif": "https://fake.test/gleif",
                "vies": "https://fake.test/vies",
                "gdelt": "https://fake.test/gdelt",
                "newsapi": "https://fake.test/newsapi",
                "opensanctions": "https://fake.test/opensanctions",
            },
            "sources": {
                "watchlists": {"ofac_sdn": False, "un_sc": True, "uk_ofsi": False, "eu_fsf": False,
                               "opensanctions": True, "local_files": []},
                "news": {"gdelt": True, "newsapi": False, "google_news_rss": False, "bing_news_rss": False},
                "registry": {"gleif": False, "vies": False},
            },
        }
        cfg_path = tmp_path / "cfg.json"
        cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
        bundle_path = tmp_path / "bundle_entrada.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        out = tmp_path / "out"

        un_xml = _un_xml_with_entity("CONSTRUCCIONES EJEMPLO SL")
        article_day = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y%m%dT%H%M%SZ")

        def handler(url, headers, idx):
            if "fake.test/un_sc.xml" in url:
                return FakeResponse(200, un_xml)
            if "fake.test/gdelt" in url:
                if "Construcciones" not in url:
                    return {"articles": []}
                return {"articles": [{
                    "title": "Construcciones Ejemplo S.L. condenada por blanqueo de capitales",
                    "url": "https://news.example.com/a1?utm_source=x", "seendate": article_day,
                    "domain": "news.example.com",
                }]}
            if "fake.test/opensanctions" in url:
                assert headers["Authorization"] == "ApiKey OS-SECRET-XYZ-123"
                return {"results": []}
            return FakeResponse(404, b"no")

        def factory():
            return FakeSession(handler)

        monkeypatch.setattr(ke, "SESSION_FACTORY", factory)
        rc = ke.main([
            "--input", str(bundle_path), "--output", str(out), "--config", str(cfg_path),
            "--since-days", "30", "--max-news-per-entity", "10", "--timeout", "5",
        ])
        captured = capsys.readouterr()
        assert rc == ke.EXIT_ALERTS_FOUND, captured.err
        assert "Informe EDD generado en:" in captured.out
        assert "Nivel global: crítico" in captured.out
        for name in ("edd_report.json", "edd_report.md", "edd_findings.csv", "edd_manifest.json"):
            assert (out / name).is_file()
        report = json.loads((out / "edd_report.json").read_text(encoding="utf-8"))
        assert report["overall"]["risk_level"] == "critical"
        assert report["options"]["max_companies"] == 25
        assert report["options"]["opensanctions_key_configured"] is True
        assert report["options"]["newsapi_key_configured"] is True
        assert report["input"]["mode"] == "analysis_bundle_file"
        assert report["entities"][0]["watchlist_matches"][0]["source"] == "un_sc"
        assert (out / "cache").is_dir()
        # Ninguna clave secreta debe aparecer en los archivos de salida ni en la cache.
        for path in out.rglob("*"):
            if path.is_file():
                blob = path.read_bytes()
                assert b"OS-SECRET-XYZ-123" not in blob, path
                assert b"NEWS-SECRET-XYZ-456" not in blob, path

        # Segunda ejecucion en modo --offline: usa solo cache y no debe llamar a la red.
        out2 = tmp_path / "out_offline"
        rc2 = ke.main([
            "--input", str(bundle_path), "--output", str(out2), "--config", str(cfg_path),
            "--cache-dir", str(out / "cache"), "--offline", "--since-days", "30",
        ])
        cap2 = capsys.readouterr()
        assert rc2 == ke.EXIT_ALERTS_FOUND, cap2.err
        report2 = json.loads((out2 / "edd_report.json").read_text(encoding="utf-8"))
        assert report2["options"]["offline"] is True
        assert report2["overall"]["risk_level"] == "critical"
        assert (out2 / "cache").exists() is False  # cache externa indicada por --cache-dir
        assert report2["paths"]["cache_dir"] == str(out / "cache")

    def test_main_validation_errors_and_unexpected(self, tmp_path, monkeypatch, capsys):
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        out = tmp_path / "out"
        # Entrada inexistente
        rc = ke.main(["--input", str(tmp_path / "no_existe.json"), "--output", str(out)])
        assert rc == 2 and "Error:" in capsys.readouterr().err
        # Parametros fuera de rango
        for bad_args in (["--since-days", "0"], ["--since-days", "3651"],
                         ["--max-news-per-entity", "0"], ["--max-news-per-entity", "501"],
                         ["--timeout", "0"], ["--timeout", "300.1"]):
            rc = ke.main(["--input", str(bundle_path), "--output", str(out)] + bad_args)
            assert rc == 2, bad_args
            assert "Error:" in capsys.readouterr().err
        # Config invalida / inexistente
        bad_cfg = tmp_path / "bad.json"
        bad_cfg.write_text("{\"endpoints\": {\"gleif\": \"ftp://x\"}}", encoding="utf-8")
        rc = ke.main(["--input", str(bundle_path), "--output", str(out), "--config", str(bad_cfg)])
        assert rc == 2 and "Error:" in capsys.readouterr().err
        rc = ke.main(["--input", str(bundle_path), "--output", str(out), "--config", str(tmp_path / "no_cfg.json")])
        assert rc == 2 and "Error:" in capsys.readouterr().err
        # Bundle anonimizado
        red = tmp_path / "red.json"
        red.write_text(json.dumps(make_bundle(redacted=True)), encoding="utf-8")
        rc = ke.main(["--input", str(red), "--output", str(out)])
        assert rc == 2 and "Error:" in capsys.readouterr().err
        # Error inesperado -> codigo 1
        monkeypatch.setattr(ke, "prepare_entities", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("fallo simulado")))
        rc = ke.main(["--input", str(bundle_path), "--output", str(out)])
        assert rc == 1 and "Error inesperado" in capsys.readouterr().err

    def test_main_flags_no_sources_and_enable_public_rss(self, tmp_path, monkeypatch, capsys):
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
        out = tmp_path / "out"

        # Sin fuentes: no debe hacerse ninguna peticion HTTP.
        class NoNetworkSession:
            def __init__(self):
                self.calls = 0

            def get(self, *a, **k):
                self.calls += 1
                raise AssertionError("no se esperaba red")

            def close(self):
                pass

        sessions: list = []

        def factory():
            s = NoNetworkSession()
            sessions.append(s)
            return s

        monkeypatch.setattr(ke, "SESSION_FACTORY", factory)
        rc = ke.main([
            "--input", str(bundle_path), "--output", str(out),
            "--no-watchlists", "--no-news", "--no-registry", "--enable-public-rss",
        ])
        cap = capsys.readouterr()
        # Desactivar fuentes deja el nivel indeterminado: fail-closed, nunca 0.
        assert rc == ke.EXIT_SOURCE_DEGRADED, cap.err
        assert "Cobertura completa: NO" in cap.out
        assert all(s.calls == 0 for s in sessions)
        report = json.loads((out / "edd_report.json").read_text(encoding="utf-8"))
        assert report["options"]["watchlists_enabled"] is False
        assert report["options"]["news_enabled"] is False
        assert report["options"]["registry_enabled"] is False
        assert report["options"]["public_rss_enabled"] is True
        assert report["overall"]["risk_level"] == "undetermined"

    @pytest.mark.skipif(kp is None, reason="modulo opcional kyb_preprocess no presente en este repo")
    def test_main_raw_document_pipeline(self, tmp_path, monkeypatch, capsys):
        class FakeResult:
            def __init__(self, text):
                self.text_content = text

        class FakeMarkItDown:
            def convert(self, path):
                p = Path(path)
                if p.suffix.lower() == ".pdf":
                    return FakeResult("")
                return FakeResult(p.read_text(encoding="utf-8"))

        monkeypatch.setattr(kp, "MarkItDown", lambda: FakeMarkItDown())
        doc = tmp_path / "ficha.txt"
        doc.write_text(
            "Escritura de constitucion\nAlpha S.L. CIF B12345674\nDomicilio social en Madrid\n"
            "Administrador unico Juan Perez\nJuan Perez posee 60% de Alpha S.L.\n",
            encoding="utf-8",
        )
        out = tmp_path / "out"
        rc = ke.main([
            "--input", str(doc), "--output", str(out),
            "--no-watchlists", "--no-news", "--no-registry",
        ])
        cap = capsys.readouterr()
        assert rc == ke.EXIT_SOURCE_DEGRADED, cap.err  # sin fuentes: nivel indeterminado
        assert (out / "pipeline" / "analysis" / "analysis_bundle.json").is_file()
        report = json.loads((out / "edd_report.json").read_text(encoding="utf-8"))
        assert report["input"]["mode"] == "raw_documents"
        assert report["overall"]["entities_total"] >= 2
        assert any(e["kind"] == "company" for e in report["entities"])
        assert any(e["kind"] == "person" for e in report["entities"])
