"""Pruebas extremo a extremo offline: umbrales minimos, manifiesto, ficha, CSV y adaptadores."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import kyb_edd as ke
from edd_screener import __version__, manifest, matching, risk_rules
from edd_screener.sources import debarment, footprint, jurisdictions, supervisors
from test_kyb_edd import (
    ADD_CSV,
    ALT_CSV,
    SDN_CSV,
    FakeResponse,
    FakeSession,
    load_config_safe,
    make_client,
    make_clock,
)

COMPANY = "Construcciones Ejemplo S.L."
HARMLESS = "Construcciones Ejemplo abre una oficina"


def write_config(tmp_path: Path, *, min_ofac: int = 1) -> Path:
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps({
        "min_records": {"ofac_sdn": min_ofac},
        "endpoints": {
            "ofac_sdn": "https://fake.test/sdn.csv", "ofac_alt": "https://fake.test/alt.csv",
            "ofac_add": "https://fake.test/add.csv", "gdelt": "https://fake.test/gdelt",
        },
        "sources": {
            "watchlists": {"ofac_sdn": True, "un_sc": False, "uk_ofsi": False, "eu_fsf": False, "opensanctions": False},
            "news": {"gdelt": True, "newsapi": False},
            "registry": {"gleif": False, "vies": False},
        },
    }), encoding="utf-8")
    return path


def run_cli(tmp_path: Path, monkeypatch, *, titles: tuple[str, ...] = (), min_ofac: int = 1,
            company: str = COMPANY, input_file: Path | None = None) -> tuple[int, Path]:
    """Ejecuta la CLI con OFAC y GDELT simulados. Devuelve (codigo de salida, carpeta de salida)."""
    seen = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    articles = [
        {"title": t, "url": f"https://news.example.com/{i}", "seendate": seen, "domain": "news.example.com"}
        for i, t in enumerate(titles)
    ]

    def handler(url, headers, idx):
        for name, data in (("sdn", SDN_CSV), ("alt", ALT_CSV), ("add", ADD_CSV)):
            if url.endswith(f"/{name}.csv"):
                return FakeResponse(200, data)
        return {"articles": articles}

    monkeypatch.setattr(ke, "SESSION_FACTORY", lambda: FakeSession(handler))
    monkeypatch.setattr(ke, "_sleep", lambda seconds: None)
    out = tmp_path / "out"
    code = ke.main([
        f"--input={input_file}" if input_file else f"--company={company}",
        "--output", str(out), "--config", str(write_config(tmp_path, min_ofac=min_ofac)),
        "--since-days", "30",
    ])
    return code, out


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def executive_card(out: Path) -> list[str]:
    lines = (out / "edd_report.md").read_text(encoding="utf-8").splitlines()
    start = lines.index("## Ficha ejecutiva (triaje humano)")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("- **Generado:**"))
    return lines[start:end]


class TestCoverage:
    def test_below_min_records_exits_20(self, tmp_path, monkeypatch):
        code, out = run_cli(tmp_path, monkeypatch, min_ofac=5000)
        assert code == 20
        report = read_json(out / "edd_report.json")
        assert "SOURCE_BELOW_MIN_RECORDS" in report["overall"]["finding_codes"]
        assert report["overall"]["risk_level"] == "undetermined"
        assert report["overall"]["degraded_sources"] == ["ofac_sdn"]

    def test_degraded_prevails_over_alerts(self, tmp_path, monkeypatch):
        code, out = run_cli(tmp_path, monkeypatch, min_ofac=5000, titles=(f"{COMPANY} condenada por fraude",))
        overall = read_json(out / "edd_report.json")["overall"]
        assert overall["alert_count"] > 0 and overall["risk_score"] < 40
        assert overall["risk_level"] == "undetermined" and code == 20

    def test_partial_source_also_makes_the_level_undetermined(self, tmp_path):
        cfg = load_config_safe()
        cfg["sources"]["watchlists"]["un_sc"] = True
        cfg["sources"]["news"].update({"gdelt": True})
        cfg["endpoints"].update({"un_sc": "https://fake.test/un.xml", "gdelt": "https://fake.test/gdelt"})
        un_xml = (
            b"<CONSOLIDATED_LIST><ENTITIES><ENTITY><DATAID>1</DATAID><FIRST_NAME>OTRA</FIRST_NAME></ENTITY>"
            b"</ENTITIES></CONSOLIDATED_LIST>"
        )
        calls = iter([{"articles": []}, FakeResponse(500, b"")])
        _, now, monotonic = make_clock()
        client = make_client(
            tmp_path, session=FakeSession(lambda url, h, i: un_xml if "un.xml" in url else next(calls)),
            now_func=now, monotonic_func=monotonic, sleep_func=lambda s: None,
        )
        prepared = ke.prepare_entities(None, tmp_path, company_override=COMPANY)
        prepared["all_entities"].append({**prepared["companies"][0], "entity_id": "C02", "name": "Beta Dos S.L."})
        screening = ke.run_screening(client, cfg, prepared, since_days=30)
        assert screening["coverage"]["watchlist_coverage_ok"] and screening["coverage"]["news_coverage_ok"]
        assert screening["overall"]["degraded_sources"] == ["gdelt"]
        assert screening["overall"]["risk_level"] == "undetermined"


class TestManifest:
    def test_run_manifest_traceability(self, tmp_path, monkeypatch):
        code, out = run_cli(tmp_path, monkeypatch)
        assert code == 0
        data = read_json(out / "run_manifest.json")
        assert data["engine_version"] == __version__ == "2.1.0"
        assert data["git_commit"]
        assert data["ruleset_sha256"] == hashlib.sha256(Path(risk_rules.__file__).read_bytes()).hexdigest()
        assert all({"sha256", "record_count", "status"} <= set(src) for src in data["sources"])
        ofac = next(src for src in data["sources"] if src["source"] == "ofac_sdn")
        assert ofac["sha256"] == hashlib.sha256(SDN_CSV).hexdigest() and ofac["record_count"] == 4
        cached = {entry["sha256"] for entry in data["replay"]["http_cache"]}
        assert {hashlib.sha256(d).hexdigest() for d in (SDN_CSV, ALT_CSV, ADD_CSV)} <= cached
        assert data["replay"]["company"] == COMPANY

    def test_git_commit_falls_back_to_unknown(self, tmp_path, monkeypatch):
        assert manifest.git_commit(tmp_path) == "unknown"
        (tmp_path / ".git").mkdir()

        def failing(*args, **kwargs):
            assert kwargs["timeout"] == 2
            raise FileNotFoundError("git")

        monkeypatch.setattr(manifest.subprocess, "run", failing)
        assert manifest.git_commit(tmp_path) == "unknown"

    def test_as_of_requires_offline(self, tmp_path, capsys):
        base = [f"--company={COMPANY}", "--output", str(tmp_path / "o")]
        assert ke.main([*base, "--as-of", "2026-12-01T00:00:00Z"]) == 2
        assert ke.main([*base, "--offline", "--as-of", "ayer"]) == 2
        assert "--as-of" in capsys.readouterr().err


class TestExecutiveCard:
    def test_clean(self, tmp_path, monkeypatch):
        code, out = run_cli(tmp_path, monkeypatch)
        card = executive_card(out)
        text = "\n".join(card)
        assert code == 0 and len(card) <= 12
        assert "**Veredicto:** limpio" in text and "incompletas:** ninguna" in text
        assert COMPANY in text

    def test_review_with_attribution_breakdown(self, tmp_path, monkeypatch):
        titles = (f"{COMPANY} condenada por fraude", f"{COMPANY} demandó a su proveedor por estafa",
                  "Un tercero, detenido por soborno", HARMLESS)
        code, out = run_cli(tmp_path, monkeypatch, titles=titles)
        text = "\n".join(executive_card(out))
        assert code == 10 and "**Veredicto:** revisar" in text
        assert "3 (directa: 1, ambigua: 1, solo a nivel de artículo: 1); resultados sin término de riesgo: 1" in text
        assert "condenada por fraude" in text

    def test_undetermined_lists_the_degraded_source(self, tmp_path, monkeypatch):
        _, out = run_cli(tmp_path, monkeypatch, min_ofac=5000)
        text = "\n".join(executive_card(out))
        assert "**Veredicto:** indeterminado" in text and "ofac\\_sdn (incomplete)" in text

    def test_list_hit(self, tmp_path, monkeypatch):
        code, out = run_cli(tmp_path, monkeypatch, company="Acme Sanctions S.L.", titles=("x fraude", "y soborno"))
        card = executive_card(out)
        assert code == 10 and len(card) <= 12
        assert "ACME SANCTIONS SL" in "\n".join(card)

    @pytest.mark.parametrize(("overall", "verdict"), [
        ({"hard_hits_count": 1, "risk_level": "undetermined"}, "revisar"),
        ({"alert_count": 1, "risk_level": "undetermined"}, "indeterminado"),
        ({"alert_count": 1, "risk_level": "high", "screening_complete": False}, "revisar"),
        ({"risk_level": "low", "screening_complete": False}, "indeterminado"),
        ({"risk_level": "low", "screening_complete": True}, "limpio"),
    ])
    def test_verdict(self, overall, verdict):
        assert ke.triage_verdict(overall) == verdict


def test_csv_formula_injection_is_neutralised(tmp_path):
    findings = [
        ke.make_raw_finding("X", "low", "adverse_media", "=CMD|' /C calc'!A0", source="@origen"),
        {**ke.make_raw_finding("Y", "low", "adverse_media", "resumen"), "entity_name": " +SUM(A1:A9)"},
    ]
    ke.write_reports({"findings": findings, "overall": {}}, tmp_path)
    rows = list(csv.DictReader(io.StringIO((tmp_path / "edd_findings.csv").read_text(encoding="utf-8"))))
    assert rows[0]["summary"] == "'=CMD|' /C calc'!A0" and rows[0]["source"] == "'@origen"
    assert rows[1]["entity_name"] == "'+SUM(A1:A9)"
    assert not any(value.lstrip().startswith(("=", "+", "-", "@")) for row in rows for value in row.values())


JURISDICTION = json.dumps({"snapshot_date": "2026-01-01", "entries": [{"code": "IR", "name": "Iran", "list_tier": "black"}]})
ENTRIES = json.dumps({"entries": [{"name": "Beta Corp"}], "results": [{"name": "Beta Corp"}], "warnings": [{"name": "Beta Corp"}]})
ADAPTERS = [
    (jurisdictions.FatfJurisdictionsAdapter, JURISDICTION),
    (jurisdictions.EuHighRiskAmlAdapter, JURISDICTION),
    (jurisdictions.EuTaxNonCooperativeAdapter, JURISDICTION),
    (debarment.UsCslAdapter, ENTRIES),
    (debarment.WorldBankDebarredAdapter, ENTRIES),
    (debarment.EuEdesAdapter, ENTRIES),
    (supervisors.CnmvWarningsAdapter, ENTRIES),
    (supervisors.FcaWarningsAdapter, ENTRIES),
]


@pytest.mark.parametrize(("adapter_cls", "payload"), ADAPTERS, ids=lambda v: getattr(v, "name", ""))
def test_local_adapters_offline(adapter_cls, payload, tmp_path, monkeypatch):
    monkeypatch.delenv("CSL_API_KEY", raising=False)
    adapter = adapter_cls()
    path = tmp_path / "snapshot.json"
    path.write_text(payload, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    ok = adapter.load(offline=True, local_file=path, expected_sha256=digest)
    assert ok.status.status == "ok" and ok.status.items == 1 and ok.status.snapshot_sha256 == digest
    assert len(ok.entries or ok.records) == 1
    assert adapter.load(offline=True, local_file=path, min_records=2).status.status == "incomplete"
    assert adapter.load(offline=True, local_file=path, expected_sha256="0" * 64).status.status == "degraded"
    assert adapter.load(offline=True, local_file=tmp_path / "no.json").status.status == "degraded"
    assert adapter.load(offline=True).status.status == "disabled"
    path.write_text("<html><body>bloqueado</body></html>", encoding="utf-8")
    assert adapter.load(offline=True, local_file=path).status.status == "degraded"


def test_footprint_adapter_offline(tmp_path):
    responses = {
        "rdap.org": {"events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}]},
        "dns-query": {"Answer": []},
        "crt.sh": [],
    }

    def handler(url, headers, idx):
        body = next(body for host, body in responses.items() if host in url)
        return FakeResponse(200, json.dumps(body))

    companies = [{"entity_id": "C01", "name": COMPANY, "kind": "company", "domains": ["https://example.com/x"]}]
    client = make_client(tmp_path, session=FakeSession(handler))
    _, findings, statuses = footprint.run_footprint_checks(
        client, companies, enabled=True, now_dt=datetime(2026, 12, 17, tzinfo=UTC),
    )
    assert {s.status for s in statuses} == {"ok"} and len(statuses) == 3
    assert {f.code for f in findings} == {
        "DOMAIN_YOUNG_VS_INCORPORATION", "NO_CORPORATE_EMAIL", "MISSING_DMARC", "CT_NO_CERTIFICATES",
    }
    offline = make_client(tmp_path / "vacia", session=FakeSession(None), offline=True)
    _, _, statuses = footprint.run_footprint_checks(offline, companies, enabled=True)
    assert {s.status for s in statuses} == {"degraded"}


def test_bing_rate_limit_applies_to_its_host(tmp_path):
    sleeps: list[float] = []
    _, now, monotonic = make_clock()
    cfg = load_config_safe()
    cfg["sources"]["news"]["bing_news_rss"] = True
    client = make_client(
        tmp_path, session=FakeSession(lambda *a: b"<rss><channel></channel></rss>"),
        sleep_func=sleeps.append, now_func=now, monotonic_func=monotonic,
    )
    entity = {"entity_id": "C01", "kind": "company", "name": COMPANY, "aliases": []}
    ke.fetch_bing_rss_news(client, cfg, [entity], ke.build_query_plan([entity], cfg), [], [])
    assert sleeps and all(seconds == 1.0 for seconds in sleeps)


def test_cli_uses_the_benchmarked_name_similarity():
    assert ke.name_similarity is matching.name_similarity


class TestUsCsl:
    @pytest.mark.parametrize("offline", [False, True])
    def test_api_key_without_local_file_is_a_coverage_gap(self, tmp_path, offline):
        cfg = load_config_safe()
        cfg["api_keys"]["us_csl"] = "clave"
        session = FakeSession(None)  # cualquier peticion haria fallar el test
        client = make_client(tmp_path, session=session, offline=offline)
        prepared = ke.prepare_entities(None, tmp_path, company_override=COMPANY)
        screening = ke.run_screening(client, cfg, prepared)
        status = next(s for s in screening["sources"] if s["source"] == "us_csl")
        assert session.calls == []
        assert status["status"] == "unavailable" and "us_csl_file" in status["detail"]
        assert "us_csl" in screening["overall"]["degraded_sources"]
        assert any(f["code"] == "SOURCE_UNAVAILABLE" and f["source"] == "us_csl" for f in screening["findings"])
        assert ke.compute_exit_code(screening) == 20

    def test_local_file_prevails_over_the_key(self, tmp_path):
        path = tmp_path / "csl.json"
        path.write_text(json.dumps({"total": 1, "results": [{"name": COMPANY, "type": "Entity"}]}), encoding="utf-8")
        cfg = load_config_safe()
        cfg["api_keys"]["us_csl"] = "clave"
        cfg["sources"]["debarment"]["us_csl_file"] = str(path)
        prepared = ke.prepare_entities(None, tmp_path, company_override=COMPANY)
        screening = ke.run_screening(make_client(tmp_path, session=FakeSession(None)), cfg, prepared)
        assert screening["overall"]["degraded_sources"] == []
        assert screening["entities"][0]["watchlist_matches"][0]["source"] == "us_csl"

    def test_api_page_saved_as_file_is_rejected(self, tmp_path):
        path = tmp_path / "pagina.json"
        path.write_text(json.dumps({"total": 20000, "results": [{"name": "Beta"}] * 50}), encoding="utf-8")
        status = debarment.UsCslAdapter().load(local_file=path).status
        assert status.status == "degraded" and "50 de 20000" in status.detail


@pytest.mark.parametrize("flags", [["--no-news"], ["--no-watchlists"], ["--no-news", "--no-watchlists"]])
def test_disabling_sources_exits_20(tmp_path, monkeypatch, flags):
    monkeypatch.setattr(ke, "SESSION_FACTORY", lambda: FakeSession(
        lambda url, h, i: {"articles": []} if "gdelt" in url
        else FakeResponse(200, {"sdn": SDN_CSV, "alt": ALT_CSV, "add": ADD_CSV}[url.rsplit("/", 1)[1][:3]])
    ))
    out = tmp_path / "out"
    code = ke.main([f"--company={COMPANY}", "--output", str(out), "--config", str(write_config(tmp_path)), *flags])
    assert code == 20
    assert read_json(out / "edd_report.json")["overall"]["risk_level"] == "undetermined"
    assert read_json(out / "run_manifest.json")["exit_code"] == 20


def test_news_with_very_long_url_is_kept(tmp_path):
    url = "https://news.example.com/" + "a" * 3000
    other = url + "b"
    cfg = load_config_safe()
    cfg["sources"]["news"]["gdelt"] = True
    cfg["news"]["max_query_names_per_entity"] = 1
    cfg["news"]["gdelt_min_interval_seconds"] = 0
    articles = [{"title": f"{COMPANY} condenada por fraude", "url": u} for u in (url, other)]
    prepared = ke.prepare_entities(None, tmp_path, company_override=COMPANY)
    client = make_client(tmp_path, session=FakeSession(lambda *a: {"articles": articles}))
    screening = ke.run_screening(client, cfg, prepared)
    items = screening["entities"][0]["adverse_media"]["items"]
    assert {item["url"] for item in items} == {url, other}
    finding = next(f for f in screening["findings"] if f["code"] == "ADVERSE_MEDIA_HITS")
    assert finding["url"] in (url, other)


class TestGdeltQueryLength:
    ENTITIES = [
        {"entity_id": f"C0{i}", "kind": "company", "name": name, "aliases": []}
        for i, name in enumerate(("Renta Ejemplo Banco", "Naviera Austral"), start=1)
    ]

    def _fetch(self, tmp_path, handler, *, max_chars=500, **client_options):
        cfg = load_config_safe()
        cfg["sources"]["news"]["gdelt"] = True
        cfg["endpoints"]["gdelt"] = "https://fake.test/gdelt"
        cfg["news"]["gdelt_min_interval_seconds"] = 0
        cfg["news"]["gdelt_max_query_chars"] = max_chars
        session = FakeSession(handler)
        client = make_client(tmp_path, session=session, **client_options)
        statuses: list = []
        now = datetime(2026, 12, 17, tzinfo=UTC)
        hits = ke.fetch_gdelt_news(
            client, cfg, self.ENTITIES, ke.build_query_plan(self.ENTITIES, cfg), statuses, [], since_dt=now, now_dt=now,
        )
        queries = [parse_qs(urlsplit(call["url"]).query)["query"][0] for call in session.calls]
        return hits, statuses[-1], queries, client

    def test_long_query_is_split_and_the_limit_is_remembered(self, tmp_path):
        def handler(url, headers, idx):
            query = parse_qs(urlsplit(url).query)["query"][0]
            if len(query) > 250:
                return FakeResponse(200, b"Your query was too short or too long.\n")
            return {"articles": []}

        _, status, queries, _ = self._fetch(tmp_path, handler)
        assert status["status"] == "ok" and "0 errores" in status["detail"]
        rejected = [q for q in queries if len(q) > 250]
        assert rejected == queries[:1]
        for entity in self.ENTITIES:
            sent = " ".join(q for q in queries[1:] if entity["name"] in q)
            assert all(term in sent for term in ke.NEGATIVE_QUERY_TERMS[:40])

    def test_gives_up_when_even_short_queries_are_rejected(self, tmp_path):
        _, status, queries, _ = self._fetch(
            tmp_path, lambda *a: FakeResponse(200, b"Your query was too short or too long."),
        )
        assert status["status"] == "unavailable" and len(queries) < 10

    def test_transient_text_with_http_200_is_not_cached(self, tmp_path):
        _, status, _, client = self._fetch(tmp_path, lambda *a: FakeResponse(200, b"Please limit requests"))
        assert status["status"] == "unavailable"
        assert client.used_cache_entries == {} and list(client.http_cache_dir.iterdir()) == []

    def test_default_limit_avoids_the_rejection(self, tmp_path):
        default = load_config_safe()["news"]["gdelt_max_query_chars"]
        _, status, queries, _ = self._fetch(tmp_path, lambda *a: {"articles": []}, max_chars=default)
        assert status["status"] == "ok" and max(map(len, queries)) <= 250

    def test_sporadic_429_waits_and_recovers(self, tmp_path):
        sleeps: list[float] = []

        def handler(url, headers, idx):
            return FakeResponse(429, b"Please limit requests") if idx < 3 else {"articles": []}

        _, status, queries, _ = self._fetch(tmp_path, handler, max_chars=2000, retries=2, sleep_func=sleeps.append)
        assert status["status"] == "ok" and sleeps == [20.0, 40.0, 60.0] and len(queries) == 5

    def test_stops_after_exhausting_network_retries(self, tmp_path):
        def handler(url, headers, idx):
            raise TimeoutError("Read timed out")

        _, status, queries, _ = self._fetch(tmp_path, handler, max_chars=250)
        assert status["status"] == "unavailable" and len(queries) == 1 and "omitidas" in status["detail"]
