"""OSINT de huella digital (shell company checks): RDAP, DNS (MX/NS/DMARC) y crt.sh.

Desactivado por defecto; se habilita mediante flag CLI --enable-footprint para no
ralentizar tests ni ejecuciones offline.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from edd_screener.http_client import HardenedHttpClient
from edd_screener.models import Finding, SourceStatus
from edd_screener.text_utils import clean_text, iso_utc, normalize_domain

RDAP_BASE_URL = "https://rdap.org/domain/"
DOH_BASE_URL = "https://cloudflare-dns.com/dns-query"
CRTSH_BASE_URL = "https://crt.sh/"


def _parse_iso_date(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.fromisoformat(text) if fmt is None else datetime.strptime(text, fmt)
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            continue
    return None


def parse_rdap_dates(data: bytes) -> dict[str, str]:
    """Extrae fechas de registro y expiracion de una respuesta RDAP (RFC 9083)."""
    payload = json.loads(data.decode("utf-8-sig"))
    if not isinstance(payload, dict):
        return {"registered": "", "expires": ""}
    registered = ""
    expires = ""
    for ev in payload.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        date_str = clean_text(ev.get("eventDate", ""), 40)
        if action == "registration" and not registered:
            registered = date_str
        elif action == "expiration" and not expires:
            expires = date_str
    return {"registered": registered, "expires": expires}


def parse_doh_answers(data: bytes) -> list[str]:
    """Extrae registros Answer de una respuesta DNS-over-HTTPS JSON."""
    payload = json.loads(data.decode("utf-8-sig"))
    if not isinstance(payload, dict):
        return []
    answers: list[str] = []
    for item in payload.get("Answer") or []:
        if isinstance(item, dict) and item.get("data"):
            answers.append(clean_text(str(item["data"]).strip('"'), 300))
    return answers


def parse_crtsh_entries(data: bytes) -> dict[str, Any]:
    """Resume registros de Certificate Transparency (crt.sh)."""
    payload = json.loads(data.decode("utf-8-sig"))
    if not isinstance(payload, list):
        return {"count": 0, "earliest_not_before": "", "latest_not_after": ""}
    not_befores: list[str] = []
    not_afters: list[str] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        nb = clean_text(row.get("not_before", ""), 40)
        na = clean_text(row.get("not_after", ""), 40)
        if nb:
            not_befores.append(nb)
        if na:
            not_afters.append(na)
    return {
        "count": len(payload),
        "earliest_not_before": min(not_befores) if not_befores else "",
        "latest_not_after": max(not_afters) if not_afters else "",
    }


def check_domain_footprint(
    client: HardenedHttpClient,
    domain_raw: str,
    *,
    entity: dict[str, Any] | None = None,
    incorporation_date: str = "",
    now_dt: datetime | None = None,
    young_domain_days: int = 180,
) -> tuple[dict[str, Any], list[Finding], list[SourceStatus]]:
    """Ejecuta comprobaciones RDAP, DNS (MX/NS/DMARC) y crt.sh sobre un dominio."""
    domain = normalize_domain(domain_raw)
    now = now_dt or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    now_iso = iso_utc(now)
    findings: list[Finding] = []
    statuses: list[SourceStatus] = []
    ent_id = entity.get("entity_id") if entity else None
    ent_name = entity.get("name") if entity else None
    ent_kind = entity.get("kind") if entity else None

    result: dict[str, Any] = {"domain": domain, "rdap": {}, "dns": {}, "crtsh": {}}
    if not domain:
        return result, findings, statuses

    # 1) RDAP
    t0 = time.monotonic()
    rdap_url = f"{RDAP_BASE_URL}{domain}"
    rdap_resp = client.request(rdap_url, cache_ttl_hours=24.0, max_bytes=2 * 1024 * 1024)
    if rdap_resp.ok:
        try:
            rdap_dates = parse_rdap_dates(rdap_resp.content)
            result["rdap"] = rdap_dates
            reg_dt = _parse_iso_date(rdap_dates.get("registered", ""))
            inc_dt = _parse_iso_date(incorporation_date)
            if reg_dt is not None:
                age_days = (now - reg_dt).days
                result["rdap"]["age_days"] = age_days
                if age_days < young_domain_days or (inc_dt is not None and (reg_dt - inc_dt).days > 365):
                    findings.append(
                        Finding(
                            code="DOMAIN_YOUNG_VS_INCORPORATION",
                            severity="medium",
                            classification="footprint",
                            bucket="manual_review",
                            reason_codes=("DOMAIN_YOUNG_VS_INCORPORATION",),
                            summary=(
                                f"Dominio {domain} reciente ({rdap_dates['registered']}, {age_days} dias)"
                                + (f" frente a constitucion {incorporation_date}" if inc_dt else "")
                            ),
                            entity_id=ent_id,
                            entity_name=ent_name,
                            entity_kind=ent_kind,
                            source="footprint_rdap",
                            url=rdap_url,
                            retrieved_at=rdap_resp.fetched_at or now_iso,
                            details={"domain": domain, "rdap": rdap_dates, "incorporation_date": incorporation_date},
                        )
                    )
            statuses.append(
                SourceStatus(
                    source="footprint_rdap",
                    category="footprint",
                    status="ok",
                    detail=f"RDAP {domain}",
                    items=1 if rdap_dates.get("registered") else 0,
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                    from_cache=rdap_resp.from_cache,
                    url=rdap_url,
                    http_status=rdap_resp.status,
                    retrieved_at=rdap_resp.fetched_at or now_iso,
                    snapshot_sha256=rdap_resp.sha256,
                )
            )
        except ValueError as exc:
            statuses.append(
                SourceStatus(
                    source="footprint_rdap",
                    category="footprint",
                    status="degraded",
                    detail=clean_text(str(exc), 200),
                    url=rdap_url,
                    http_status=rdap_resp.status,
                    retrieved_at=now_iso,
                )
            )
    else:
        statuses.append(
            SourceStatus(
                source="footprint_rdap",
                category="footprint",
                status="degraded",
                detail=rdap_resp.error or f"HTTP {rdap_resp.status}",
                url=rdap_url,
                http_status=rdap_resp.status,
                retrieved_at=now_iso,
            )
        )

    # 2) DNS-over-HTTPS (MX, NS, DMARC)
    t0 = time.monotonic()
    dns_ok = True
    dns_errors: list[str] = []
    dns_data: dict[str, list[str]] = {"MX": [], "NS": [], "DMARC": []}
    for label, qname, qtype in (
        ("MX", domain, "MX"),
        ("NS", domain, "NS"),
        ("DMARC", f"_dmarc.{domain}", "TXT"),
    ):
        resp = client.request(
            DOH_BASE_URL,
            params={"name": qname, "type": qtype},
            headers={"Accept": "application/dns-json"},
            cache_ttl_hours=12.0,
            max_bytes=512 * 1024,
        )
        if not resp.ok:
            dns_ok = False
            dns_errors.append(f"{label}:{resp.error or resp.status}")
            continue
        try:
            answers = parse_doh_answers(resp.content)
            if label == "DMARC":
                answers = [a for a in answers if "v=dmarc1" in a.lower()]
            dns_data[label] = answers
        except ValueError:
            dns_ok = False
            dns_errors.append(f"{label}:json_invalido")

    result["dns"] = dns_data
    if dns_ok:
        if not dns_data["MX"]:
            findings.append(
                Finding(
                    code="NO_CORPORATE_EMAIL",
                    severity="low",
                    classification="footprint",
                    bucket="manual_review",
                    reason_codes=("NO_CORPORATE_EMAIL",),
                    summary=f"El dominio {domain} no publica registros MX (posible ausencia de correo corporativo)",
                    entity_id=ent_id,
                    entity_name=ent_name,
                    entity_kind=ent_kind,
                    source="footprint_dns",
                    url=DOH_BASE_URL,
                    retrieved_at=now_iso,
                    details={"domain": domain, "dns": dns_data},
                )
            )
        if not dns_data["DMARC"]:
            findings.append(
                Finding(
                    code="MISSING_DMARC",
                    severity="info",
                    classification="footprint",
                    bucket="manual_review",
                    reason_codes=("MISSING_DMARC",),
                    summary=f"El dominio {domain} no publica politica DMARC (_dmarc.{domain})",
                    entity_id=ent_id,
                    entity_name=ent_name,
                    entity_kind=ent_kind,
                    source="footprint_dns",
                    url=DOH_BASE_URL,
                    retrieved_at=now_iso,
                    details={"domain": domain, "dns": dns_data},
                )
            )
    statuses.append(
        SourceStatus(
            source="footprint_dns",
            category="footprint",
            status="ok" if dns_ok else "degraded",
            detail=f"DNS {domain}" if dns_ok else "; ".join(dns_errors),
            items=sum(len(v) for v in dns_data.values()),
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            url=DOH_BASE_URL,
            retrieved_at=now_iso,
        )
    )

    # 3) Certificate Transparency (crt.sh)
    t0 = time.monotonic()
    ct_params = {"q": f"%.{domain}", "output": "json"}
    ct_resp = client.request(CRTSH_BASE_URL, params=ct_params, cache_ttl_hours=24.0, max_bytes=8 * 1024 * 1024)
    if ct_resp.ok:
        try:
            ct_info = parse_crtsh_entries(ct_resp.content)
            result["crtsh"] = ct_info
            if ct_info["count"] == 0:
                findings.append(
                    Finding(
                        code="CT_NO_CERTIFICATES",
                        severity="low",
                        classification="footprint",
                        bucket="manual_review",
                        reason_codes=("CT_NO_CERTIFICATES",),
                        summary=f"Sin certificados TLS registrados en crt.sh para {domain}",
                        entity_id=ent_id,
                        entity_name=ent_name,
                        entity_kind=ent_kind,
                        source="footprint_crtsh",
                        url=ct_resp.url,
                        retrieved_at=ct_resp.fetched_at or now_iso,
                        details={"domain": domain, "crtsh": ct_info},
                    )
                )
            statuses.append(
                SourceStatus(
                    source="footprint_crtsh",
                    category="footprint",
                    status="ok",
                    detail=f"crt.sh {domain}",
                    items=int(ct_info["count"]),
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                    from_cache=ct_resp.from_cache,
                    url=ct_resp.url,
                    http_status=ct_resp.status,
                    retrieved_at=ct_resp.fetched_at or now_iso,
                    snapshot_sha256=ct_resp.sha256,
                )
            )
        except ValueError as exc:
            statuses.append(
                SourceStatus(
                    source="footprint_crtsh",
                    category="footprint",
                    status="degraded",
                    detail=clean_text(str(exc), 200),
                    url=ct_resp.url,
                    http_status=ct_resp.status,
                    retrieved_at=now_iso,
                )
            )
    else:
        statuses.append(
            SourceStatus(
                source="footprint_crtsh",
                category="footprint",
                status="degraded",
                detail=ct_resp.error or f"HTTP {ct_resp.status}",
                url=ct_resp.url,
                http_status=ct_resp.status,
                retrieved_at=now_iso,
            )
        )

    return result, findings, statuses


def run_footprint_checks(
    client: HardenedHttpClient,
    companies: Sequence[dict[str, Any]],
    *,
    enabled: bool = False,
    now_dt: datetime | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], list[Finding], list[SourceStatus]]:
    """Ejecuta huella digital para sociedades con dominio declarado cuando enabled=True."""
    if not enabled:
        return {}, [], [
            SourceStatus(
                source="digital_footprint",
                category="footprint",
                status="disabled",
                detail="desactivado por defecto (activar con --enable-footprint)",
                retrieved_at=iso_utc(now_dt),
            )
        ]
    by_entity: dict[str, list[dict[str, Any]]] = {}
    all_findings: list[Finding] = []
    all_statuses: list[SourceStatus] = []
    any_domain = False
    for comp in companies:
        domains = [normalize_domain(str(d)) for d in (comp.get("domains") or [])]
        domains = [d for d in domains if d]
        if not domains:
            continue
        any_domain = True
        eid = str(comp.get("entity_id", ""))
        for dom in domains[:3]:
            res, f_list, s_list = check_domain_footprint(
                client,
                dom,
                entity=comp,
                incorporation_date=str(comp.get("incorporation_date") or ""),
                now_dt=now_dt,
            )
            by_entity.setdefault(eid, []).append(res)
            all_findings.extend(f_list)
            all_statuses.extend(s_list)
    if not any_domain:
        all_statuses.append(
            SourceStatus(
                source="digital_footprint",
                category="footprint",
                status="skipped",
                detail="ninguna sociedad aporta campo 'domains'/'domain'",
                retrieved_at=iso_utc(now_dt),
            )
        )
    return by_entity, all_findings, all_statuses
