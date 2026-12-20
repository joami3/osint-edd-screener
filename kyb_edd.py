"""Modulo OSINT / Enhanced Due Diligence (EDD) para el pipeline KYB.

Complementa a kyb_preprocess.py y kyb_analysis.py buscando de forma automatica
fuentes OSINT publicas y noticias negativas sobre la sociedad analizada, sus
accionistas, administradores y personas/entidades relacionadas.

Uso:
    python kyb_edd.py --input <ficha|carpeta_docs|salida_preprocess|analysis_bundle.json> \
        --output ./edd_out [--offline] [--enable-public-rss] [--since-days 365]

Entradas admitidas:
  - Documentacion en bruto (PDF, DOCX, XLSX, CSV, TXT, MD): se ejecuta
    automaticamente kyb_preprocess.py + kyb_analysis.py en <output>/pipeline/.
  - Carpeta de salida de kyb_preprocess.py (con batch_manifest.json): se ejecuta
    kyb_analysis.py y se consume analysis_bundle.json.
  - Carpeta/salida de kyb_analysis.py o analysis_bundle.json directo.
  - --entities ficha.json: ficha estructurada adicional (sociedad, accionistas,
    directivos) que se fusiona con las entidades extraidas de la documentacion.

Fuentes OSINT (solo datos publicos, sin scraping de areas privadas):
  - Listas oficiales de sanciones: OFAC SDN (EE.UU.), UN Consolidated List,
    UK OFSI Consolidated List y EU Consolidated Financial Sanctions List.
  - OpenSanctions (opcional; requiere API key por variable de entorno) para PEP,
    sanciones y watchlists ampliadas.
  - Listas locales propias (CSV/JSON) para PEP/watchlists internas.
  - Noticias: GDELT DOC 2.0 API (activa por defecto, sin clave), NewsAPI
    (opcional con clave), RSS de Google News/Bing News (desactivados por
    defecto; habilitar con --enable-public-rss o configuracion) y feeds RSS/Atom
    personalizados (configuracion).
  - Registro: GLEIF (LEI) y VIES (VAT/CIF intracomunitario).

Salidas en --output:
  - edd_report.json      : informe estructurado completo con trazabilidad.
  - edd_report.md        : informe legible para analistas.
  - edd_findings.csv     : hallazgos en formato tabular.
  - edd_manifest.json    : manifiesto, hashes, contadores, estado de fuentes.
  - pipeline/            : salidas de kyb_preprocess.py / kyb_analysis.py si se
                           generaron a partir de documentacion en bruto.
  - cache/               : cache HTTP local (por defecto <output>/cache). Contiene
                           los terminos de busqueda (posible PII): tratese como
                           confidencial y apliquese la politica de retencion.

Aviso legal: la herramienta consulta exclusivamente fuentes publicas y abiertas,
respeta limites de tasa y no accede a areas privadas ni elude controles. Los
resultados son indicios para revision humana: una coincidencia por nombre no
confirma identidad y la ausencia de resultados no equivale a ausencia de riesgo.
No constituye asesoramiento legal ni una decision automatizada (RGPD art. 22).

Codigos de salida: 0 limpio, 1 error inesperado, 2 error CLI/entrada/config,
10 alertas para revision humana, 20 fuente degradada/incompleta (fail-closed).
"""

import argparse
import csv
import requests
import email.utils
import gzip
import hashlib
import html
import importlib
import io
import json
import math
import os
import re
import shutil
import sys
import tempfile
import time
import unicodedata
import urllib.parse
import zlib
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SRC_DIR = Path(__file__).resolve().parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from edd_screener import (  # noqa: E402
    EXIT_ALERTS_FOUND,
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_SOURCE_DEGRADED,
    EXIT_UNEXPECTED_ERROR,
    PARSER_VERSION,
    RULES_VERSION,
    __version__ as SCREENER_VERSION,
)
from edd_screener.identifiers import (  # noqa: E402
    MIN_ID_MATCH_LENGTH,
    build_identifier_record,
    namespaces_compatible,
    normalize_id_value,
    parse_eu_vat,
    validate_lei_checksum,
)
from edd_screener.manifest import build_run_manifest  # noqa: E402
from edd_screener.matching import (  # noqa: E402
    compare_identifiers,
    evaluate_match_decision,
    token_jaccard,
)
from edd_screener.risk_rules import (  # noqa: E402
    NEGATIVE_QUERY_TERMS as _CORE_NEGATIVE_QUERY_TERMS,
    RISK_RULES as _CORE_RISK_RULES,
    classify_risk_text as _core_classify_risk_text,
)
from edd_screener.sources.debarment import (  # noqa: E402
    EuEdesAdapter,
    UsCslAdapter,
    WorldBankDebarredAdapter,
)
from edd_screener.sources.footprint import run_footprint_checks  # noqa: E402
from edd_screener.sources.jurisdictions import (  # noqa: E402
    EuHighRiskAmlAdapter,
    EuTaxNonCooperativeAdapter,
    FatfJurisdictionsAdapter,
    match_entity_jurisdictions,
)
from edd_screener.sources.supervisors import (  # noqa: E402
    CnmvWarningsAdapter,
    FcaWarningsAdapter,
)
from edd_screener.text_utils import (  # noqa: E402
    normalize_domain,
    sanitize_csv_cell,
)
from edd_screener.validation import (  # noqa: E402
    looks_like_html,
    parse_xml_strict,
    validate_eu_fsf_xml,
    validate_ofac_sdn_csv,
    validate_uk_ofsi_csv,
    validate_un_xml,
)

EDD_VERSION = f"osint_edd_screener/{SCREENER_VERSION}"
DEFAULT_USER_AGENT = "osint-edd-screener/2.0 (Enhanced Due Diligence; public OSINT screening)"
SUPPORTED_DOC_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".csv", ".txt", ".md"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABELS = {
    "critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo", "info": "informativo",
}
RISK_LEVEL_LABELS = {
    "critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo",
    "undetermined": "indeterminado (cobertura insuficiente)",
}
LEGAL_NOTICE = (
    "Aviso legal: este informe se elabora exclusivamente con fuentes publicas y abiertas, "
    "respetando los terminos de uso y limites de tasa de cada proveedor. No accede a areas "
    "privadas, no elude controles de acceso y no constituye asesoramiento legal. Las "
    "coincidencias son potenciales: la identidad debe verificarse documentalmente por un "
    "analista antes de cualquier decision. No se toma ninguna decision automatizada sobre "
    "las personas (RGPD art. 22). La ausencia de resultados no implica ausencia de riesgo, "
    "especialmente si la cobertura de fuentes es incompleta. Los datos se tratan bajo la "
    "base juridica de interes legitimo y deben someterse a minimizacion y plazos de "
    "retencion; la cache local contiene terminos de busqueda (posible PII)."
)
CATEGORY_LABELS = {
    "terrorism_financing": "financiación del terrorismo",
    "money_laundering": "blanqueo de capitales",
    "organized_crime": "crimen organizado",
    "sanctions_violations": "incumplimiento de sanciones",
    "fraud": "fraude/estafa",
    "corruption_bribery": "corrupción/soborno",
    "tax_crime": "delito fiscal",
    "market_abuse": "abuso de mercado",
    "cybercrime": "ciberdelincuencia",
    "regulatory_enforcement": "actuación regulatoria/sanción administrativa",
    "insolvency": "insolvencia",
    "labor_human_rights": "derechos laborales/humanos",
    "environmental": "incidente medioambiental",
    "investigation": "investigación judicial",
    "legal_accusations": "acusaciones/imputaciones",
    "reputational": "reputación/otras noticias negativas",
    "unclassified": "resultado de consulta negativa sin palabra clave local",
    "sanctions": "sanciones",
    "pep": "persona expuesta políticamente (PEP)",
    "debarment": "exclusión/debarment",
    "wanted": "búsqueda/fugitivo",
    "regulatory": "regulatorio",
    "watchlist": "watchlist",
}
EU_COUNTRIES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "EL",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI",
    "ES", "SE", "XI",
}
LEGAL_SUFFIX_WORDS = {
    "sl", "sa", "sau", "slu", "sll", "slne", "sas", "sc", "scp", "scoop", "cb", "scc",
    "llc", "ltd", "limited", "inc", "incorporated", "corp", "corporation", "plc", "gmbh",
    "ag", "bv", "nv", "sarl", "srl", "spa", "sapa", "sociedad", "anonima", "anonimas",
    "limitada", "limitadas", "unipersonal", "co", "company", "llp", "lp", "pte", "pty",
}
NAME_STOPWORDS = {
    "de", "del", "la", "las", "los", "el", "y", "e", "en", "con", "para", "por", "the",
    "of", "and", "for", "a", "an", "und", "et", "da", "do", "dos", "das",
}
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HTML_BLOCK_RE = re.compile(r"(?is)<(script|style)[^>]*>.*?</\1\s*>")
HTML_TAG_RE = re.compile(r"(?s)<[^>]+>")

DEFAULT_ENDPOINTS = {
    "ofac_sdn": "https://www.treasury.gov/ofac/downloads/sdn.csv",
    "ofac_alt": "https://www.treasury.gov/ofac/downloads/alt.csv",
    "ofac_add": "https://www.treasury.gov/ofac/downloads/add.csv",
    "un_sc": "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
    "uk_ofsi": "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
    "eu_fsf": "https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
    "gleif": "https://api.gleif.org/api/v1",
    "vies": "https://ec.europa.eu/taxation_customs/vies/rest-api",
    "gdelt": "https://api.gdeltproject.org/api/v2/doc/doc",
    "google_news_rss": "https://news.google.com/rss/search",
    "bing_news_rss": "https://www.bing.com/news/search",
    "newsapi": "https://newsapi.org/v2/everything",
    "opensanctions": "https://api.opensanctions.org/search/default",
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "contact": "",
    "since_days": 365,
    "max_companies": 25,
    "max_persons": 50,
    "timeout_seconds": 20.0,
    "retries": 2,
    "cache_ttl_hours": 12.0,
    "cache_dir": "",
    "offline": False,
    "watchlist_min_score": 80.0,
    "watchlist_max_matches_per_entity": 10,
    "opensanctions_min_score": 0.6,
    "sources": {
        "watchlists": {
            "ofac_sdn": True,
            "un_sc": True,
            "uk_ofsi": True,
            "eu_fsf": True,
            "opensanctions": True,
            "local_files": [],
        },
        "news": {
            "gdelt": True,
            "newsapi": True,
            "google_news_rss": False,
            "bing_news_rss": False,
            "custom_feeds": [],
        },
        "registry": {
            "gleif": True,
            "vies": True,
        },
        "jurisdictions": {
            "fatf_file": "",
            "fatf_sha256": "",
            "eu_aml_file": "",
            "eu_aml_sha256": "",
            "eu_tax_file": "",
            "eu_tax_sha256": "",
        },
        "debarment": {
            "us_csl_file": "",
            "us_csl_sha256": "",
            "worldbank_file": "",
            "worldbank_sha256": "",
            "eu_edes_file": "",
            "eu_edes_sha256": "",
        },
        "supervisors": {
            "cnmv_file": "",
            "cnmv_sha256": "",
            "fca_file": "",
            "fca_sha256": "",
        },
        "footprint": {
            "enabled": False,
        },
    },
    "min_records": {
        "ofac_sdn": 1,
        "un_sc": 1,
        "uk_ofsi": 1,
        "eu_fsf": 1,
    },
    "news": {
        "max_query_names_per_entity": 2,
        "max_results": {
            "gdelt": 75, "google_news_rss": 50, "bing_news_rss": 50, "newsapi": 50,
        },
        "max_hits_per_entity": 40,
        "min_name_score": 80.0,
        "max_query_terms": 40,
        "gdelt_min_interval_seconds": 6.0,
        "rss_min_interval_seconds": 1.0,
        "google_news_editions": [
            {"hl": "es", "gl": "ES", "ceid": "ES:es"},
            {"hl": "en-US", "gl": "US", "ceid": "US:en"},
        ],
        "bing_markets": ["es-ES", "en-US"],
        "custom_feeds": [],
    },
    "registry": {
        "max_gleif_queries": 30,
        "max_vies_queries": 10,
        "default_country": "ES",
        "cache_ttl_hours": 24.0,
    },
    "endpoints": dict(DEFAULT_ENDPOINTS),
    "api_keys": {"opensanctions": "", "newsapi": "", "us_csl": ""},
}


# ---------------------------------------------------------------------------
# Utilidades de texto y saneamiento
# ---------------------------------------------------------------------------

def fold_text(value: Any) -> str:
    """Minusculas sin acentos para comparaciones deterministas."""
    text = "" if value is None else str(value)
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def norm_space(value: Any) -> str:
    return re.sub(r"\s+", " ", "" if value is None else str(value)).strip()


def clean_text(value: Any, max_chars: Optional[int] = None) -> str:
    if value is None:
        return ""
    text = str(value)
    text = unicodedata.normalize("NFC", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = CONTROL_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if max_chars is not None and max_chars >= 0 and len(text) > max_chars:
        if max_chars <= 1:
            return text[:max_chars]
        return text[: max_chars - 1].rstrip() + "…"
    return text


def strip_html(value: Any, max_chars: Optional[int] = None) -> str:
    if value is None:
        return ""
    text = str(value)
    text = HTML_BLOCK_RE.sub(" ", text)
    text = HTML_TAG_RE.sub(" ", text)
    text = html.unescape(text)
    return clean_text(text, max_chars)


def md_cell(value: Any) -> str:
    return clean_text(value).replace("|", "\\|")


def md_escape(value: Any) -> str:
    text = clean_text(value)
    for ch in ("\\", "[", "]", "<", ">", "*", "_", "`"):
        text = text.replace(ch, "\\" + ch)
    return text.replace("|", "\\|")


def is_http_url(url: Any) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def safe_url(url: Any, max_chars: int = 2000) -> str:
    text = clean_text(url, max_chars)
    if not is_http_url(text):
        return ""
    text = text.replace(" ", "%20").replace("(", "%28").replace(")", "%29")
    text = text.replace("<", "%3C").replace(">", "%3E").replace('"', "%22").replace("'", "%27")
    return text


def md_link(url: Any, label: Any = None) -> str:
    safe = safe_url(url)
    text = md_escape(label if label not in (None, "") else (safe or url or ""))
    if not safe:
        return text
    return f"[{text}]({safe})"


def write_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.replace(tmp, path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> Optional[str]:
    try:
        return sha256_bytes(path.read_bytes())
    except OSError:
        return None


def safe_error(exc: BaseException) -> str:
    return clean_text(f"{type(exc).__name__}: {exc}", 500)


def iso_utc(dt: Optional[datetime] = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = clean_text(value, 120)
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S"):
        try:
            return datetime.strptime(text[:16], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
        if dt is not None:
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d %b %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def canonicalize_url(url: Any) -> str:
    raw = clean_text(url, 2000)
    if not raw:
        return ""
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.netloc:
        return ""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    if host.startswith("www."):
        host = host[4:]
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    tracking_exact = {"fbclid", "gclid", "igshid", "mc_cid", "mc_eid", "oc", "ocid", "ref", "ref_src", "cmpid", "ito"}
    pairs = []
    for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        kl = k.lower()
        if kl.startswith("utm_") or kl in tracking_exact:
            continue
        pairs.append((k, v))
    pairs.sort()
    query = urllib.parse.urlencode(pairs)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def sanitize_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [sanitize_json_value(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return iso_utc(value)
    try:
        if hasattr(value, "item"):
            return sanitize_json_value(value.item())
    except Exception:
        pass
    return clean_text(value)


def dedupe_preserve(items: Iterable[Any]) -> List[Any]:
    seen: Set[Any] = set()
    out: List[Any] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def dedupe_strings(items: Iterable[Any], max_items: Optional[int] = None) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        text = clean_text(item)
        if not text:
            continue
        key = text.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(text)
        if max_items is not None and len(out) >= max_items:
            break
    return out


def collapse_dotted_abbrev(name: str) -> str:
    def repl(match: re.Match) -> str:
        return match.group(0).replace(".", "").replace(" ", "")
    return re.sub(r"(?i)(?<![a-z0-9])(?:[a-z]\.\s*){2,}", repl, name)


def clean_company_suffix(name: str, max_chars: int = 200) -> str:
    text = clean_text(name, max_chars)
    if not text:
        return ""
    text = collapse_dotted_abbrev(text)
    text = re.sub(r"\b(?:sociedad\s+anonima(?:\s+unipersonal)?|sociedad\s+limitada(?:\s+unipersonal)?|sociedad\s+limitada\s+nueva\s+empresa)\b", "", text, flags=re.IGNORECASE)
    tokens = re.findall(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9]+", text)
    while tokens and fold_text(tokens[-1]) in LEGAL_SUFFIX_WORDS:
        tokens.pop()
    while tokens and fold_text(tokens[-1]) in {"de", "y", "del"}:
        tokens.pop()
    result = " ".join(tokens).strip()
    return result or clean_text(name, max_chars)


def name_tokens(name: str, kind: str = "company") -> List[str]:
    folded = fold_text(collapse_dotted_abbrev(clean_text(name, 300)))
    tokens = re.findall(r"[a-z0-9]+", folded)
    tokens = [t for t in tokens if t not in NAME_STOPWORDS]
    if kind == "company":
        stripped = list(tokens)
        while stripped and stripped[-1] in LEGAL_SUFFIX_WORDS:
            stripped.pop()
        if stripped:
            tokens = stripped
    return tokens


def _tokens_compatible(a: str, b: str, allow_initial: bool = True) -> bool:
    if a == b:
        return True
    if not allow_initial:
        return False
    if len(a) == 1 and len(b) > 1 and b.startswith(a):
        return True
    if len(b) == 1 and len(a) > 1 and a.startswith(b):
        return True
    return False


def _greedy_token_match(tokens_a: Sequence[str], tokens_b: Sequence[str], allow_initial: bool = False) -> Tuple[int, bool]:
    remaining = list(tokens_b)
    matched = 0
    used_initial = False
    for tok in tokens_a:
        idx = next((i for i, other in enumerate(remaining) if other == tok), -1)
        if idx >= 0:
            remaining.pop(idx)
            matched += 1
            continue
        if allow_initial and len(tok) == 1:
            idx = next((i for i, other in enumerate(remaining) if len(other) > 1 and other.startswith(tok)), -1)
            if idx >= 0:
                remaining.pop(idx)
                matched += 1
                used_initial = True
    return matched, used_initial


def name_similarity(name_a: str, name_b: str, kind: str = "company") -> Tuple[float, str]:
    """Similitud conservadora de nombres (0-100) y etiqueta exact/strong/partial/none."""
    ta = name_tokens(name_a, kind)
    tb = name_tokens(name_b, kind)
    if not ta or not tb:
        return 0.0, "none"
    joined_a = " ".join(ta)
    joined_b = " ".join(tb)
    if joined_a == joined_b:
        return 100.0, "exact"
    if len(ta) == 1 and len(tb) == 1:
        # Un unico token solo admite coincidencia exacta (ya comprobada).
        return 0.0, "none"
    if set(ta) == set(tb):
        return 97.0, "exact"
    smaller, larger = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if len(smaller) >= 2 or (len(smaller) == 1 and len(smaller[0]) >= 5):
        matched, used_initial = _greedy_token_match(smaller, larger, allow_initial=True)
        if matched == len(smaller):
            if len(smaller) == len(larger):
                # Mismo numero de tokens con iniciales o equivalencias.
                score = 93.0 if used_initial else 91.0
                return score, "strong"
            ratio = len(smaller) / float(len(larger))
            score = round(min(87.5, 80.0 + 8.0 * ratio + (1.5 if used_initial else 0.0)), 1)
            return score, "partial"
        # Coincidencia parcial con todos menos uno (solo nombres de 3+ tokens).
        if len(smaller) >= 3 and matched >= len(smaller) - 1:
            ratio = len(smaller) / float(len(larger))
            return round(min(84.5, 78.0 + 6.0 * ratio + (1.0 if used_initial else 0.0)), 1), "partial"
    # Similitud difusa token a token (solo con >=2 tokens y tokens de longitud razonable).
    if len(smaller) >= 2 and min(len(t) for t in smaller) >= 3:
        total = 0.0
        used = [False] * len(larger)
        for tok in smaller:
            best = 0.0
            best_idx = -1
            for i, other in enumerate(larger):
                if used[i]:
                    continue
                if tok == other:
                    r = 1.0
                elif len(tok) >= 4 and len(other) >= 4 and tok[:1] == other[:1]:
                    r = SequenceMatcher(None, tok, other).ratio()
                else:
                    r = 0.0
                if r > best:
                    best = r
                    best_idx = i
            if best >= 0.85 and best_idx >= 0:
                used[best_idx] = True
                total += best
            elif len(smaller) >= 3 and len(tok) >= 4:
                # Permite un unico token no coincidente si el resto es muy alto.
                total += 0.0
            else:
                total = 0.0
                break
        avg = total / len(smaller)
        coverage = (len(smaller) / float(len(larger))) ** 0.25
        score = round(100.0 * avg * coverage, 1)
        if score >= 90.0:
            return min(score, 92.0), "strong"
        if score >= 82.0:
            return score, "partial"
    return 0.0, "none"


def exceeds_risk_threshold(score: float, label: str) -> bool:
    return score >= 80.0 and label in ("exact", "strong", "partial")


# ---------------------------------------------------------------------------
# Taxonomia de riesgo para medios adversos
# ---------------------------------------------------------------------------
# (categoria, severidad_maxima, palabras clave ES/EN; se comparan sin acentos)

RISK_RULES: List[Tuple[str, str, List[str]]] = _CORE_RISK_RULES
NEGATIVE_QUERY_TERMS: List[str] = _CORE_NEGATIVE_QUERY_TERMS


def _fold_with_map(text: str) -> Tuple[str, List[int], List[int]]:
    folded_chars: List[str] = []
    starts: List[int] = []
    ends: List[int] = []
    for idx, ch in enumerate(text):
        decomposed = unicodedata.normalize("NFKD", ch.lower())
        for part in decomposed:
            if unicodedata.combining(part):
                continue
            folded_chars.append(part)
            starts.append(idx)
            ends.append(idx + 1)
    return "".join(folded_chars), starts, ends


def _compile_risk_patterns() -> List[Tuple[re.Pattern, str, str, str, int]]:
    compiled: List[Tuple[re.Pattern, str, str, str, int]] = []
    seen: Set[Tuple[str, str]] = set()
    for order, (category, severity, keywords) in enumerate(RISK_RULES):
        for kw in keywords:
            folded = fold_text(kw).strip()
            if not folded or (folded, category) in seen:
                continue
            seen.add((folded, category))
            body = re.escape(folded).replace(r"\ ", r"\s+")
            pattern = re.compile(rf"(?<![a-z0-9]){body}(?:s|es)?(?![a-z0-9])")
            compiled.append((pattern, folded, category, severity, order))
    return compiled


RISK_PATTERNS = _compile_risk_patterns()


def classify_risk_text(text: str) -> List[Dict[str, Any]]:
    """Devuelve coincidencias de palabras clave de riesgo con exclusiones y coocurrencia."""
    return list(_core_classify_risk_text(text))


def build_excerpt(text: str, start: int, end: int, window: int = 110, max_chars: int = 360) -> str:
    text = clean_text(text)
    if not text:
        return ""
    start = max(0, min(start, len(text)))
    end = max(start, min(end, len(text)))
    s = max(0, start - window)
    e = min(len(text), end + window)
    excerpt = ("… " if s > 0 else "") + text[s:e] + (" …" if e < len(text) else "")
    return clean_text(excerpt, max_chars)


def build_negative_query(term: str, max_terms: int = 40, max_query_chars: int = 500) -> str:
    safe_term = clean_text(term, 160).replace('"', " ")
    safe_term = re.sub(r"\s+", " ", safe_term).strip()
    if not safe_term:
        return ""
    # Limites practicos de los proveedores: NewsAPI admite hasta 500 caracteres en `q` y
    # GDELT DOC 2.0 rechaza URLs/consultas demasiado largas ("query was too short or too long").
    # Se anaden terminos de forma incremental hasta agotar `max_terms` o los limites de longitud.
    max_terms = max(1, min(int(max_terms), len(NEGATIVE_QUERY_TERMS)))
    max_query_chars = max(120, int(max_query_chars))
    prefix = f'"{safe_term}" ('
    suffix = ")"
    terms: List[str] = []
    for t in NEGATIVE_QUERY_TERMS[:max_terms]:
        rendered = f'"{t}"' if " " in t else t
        candidate = prefix + " OR ".join(terms + [rendered]) + suffix
        if terms and (len(candidate) > max_query_chars or len(urllib.parse.quote(candidate, safe="")) > 850):
            break
        terms.append(rendered)
    if not terms:
        return f'"{safe_term}"'
    return prefix + " OR ".join(terms) + suffix


# ---------------------------------------------------------------------------
# Indice y matching de watchlists
# ---------------------------------------------------------------------------

def normalize_entity_type(value: Any) -> str:
    text = fold_text(value).strip()
    if text in ("person", "individual", "individuo", "persona", "persona fisica"):
        return "person"
    if text in ("company", "entity", "enterprise", "organization", "organisation", "empresa",
                "sociedad", "company/organization"):
        return "company"
    if text in ("vessel", "ship", "aircraft", "other"):
        return "other"
    return "unknown"


def normalize_list_type(value: Any) -> str:
    text = fold_text(value).strip()
    if any(k in text for k in ("sanction", "sancion", "ofac", "sdn", "embargo")):
        return "sanctions"
    if "pep" in text or "politically" in text or "expuesta" in text:
        return "pep"
    if "debar" in text or "exclu" in text or "ineligib" in text:
        return "debarment"
    if "wanted" in text or "interpol" in text or "fugitive" in text or "busqueda" in text:
        return "wanted"
    if "regulat" in text or "regulator" in text:
        return "regulatory"
    return "watchlist"


def make_watchlist_entry(
    *, source: str, list_type: str, entity_type: str, primary_name: str,
    aliases: Optional[Iterable[Any]] = None, countries: Optional[Iterable[Any]] = None,
    identifiers: Optional[Iterable[Any]] = None, dates_of_birth: Optional[Iterable[Any]] = None,
    programs: Optional[Iterable[Any]] = None, remarks: str = "", reference: str = "",
    url: str = "", extra: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    name = clean_text(primary_name, 300)
    if not name:
        return None
    alias_list = []
    for a in dedupe_strings(aliases or [], 80):
        if a.casefold() != name.casefold() and clean_text(a, 300):
            alias_list.append(clean_text(a, 300))
        if len(alias_list) >= 60:
            break
    country_list = dedupe_strings(countries or [], 20)
    id_list: List[Dict[str, str]] = []
    seen_ids: Set[Tuple[str, str]] = set()
    for ident in identifiers or []:
        if isinstance(ident, dict):
            itype = clean_text(ident.get("type", ""), 60) or "id"
            ivalue = clean_text(ident.get("value", ""), 120)
        else:
            itype = "id"
            ivalue = clean_text(ident, 120)
        if not ivalue or ivalue in ("-0-", "---", "n/a", "na", "none"):
            continue
        key = (itype.casefold(), ivalue.casefold())
        if key in seen_ids:
            continue
        seen_ids.add(key)
        id_list.append({"type": itype, "value": ivalue})
        if len(id_list) >= 30:
            break
    dob_list = dedupe_strings([d for d in (dates_of_birth or []) if clean_text(d) not in ("", "-0-", "---", "dd/mm/yyyy")], 12)
    prog_list = dedupe_strings(programs or [], 12)
    entry: Dict[str, Any] = {
        "source": clean_text(source, 80) or "watchlist",
        "list_type": normalize_list_type(list_type),
        "entity_type": normalize_entity_type(entity_type),
        "primary_name": name,
        "aliases": alias_list,
        "countries": country_list,
        "identifiers": id_list,
        "dates_of_birth": dob_list,
        "programs": prog_list,
        "remarks": clean_text(remarks, 600),
        "reference": clean_text(reference, 120),
        "url": safe_url(url, 500),
    }
    if extra:
        for k, v in extra.items():
            if k not in entry:
                entry[k] = sanitize_json_value(v)
    return entry


def _entry_names(entry: Dict[str, Any]) -> List[str]:
    return [entry["primary_name"]] + list(entry.get("aliases") or [])


class WatchlistIndex:
    """Indice en memoria de entradas de listas para matching por nombre/alias/ID."""

    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []
        self._token_index: Dict[str, Set[int]] = {}
        self._id_index: Dict[str, Set[int]] = {}
        self.total_alias_rows = 0

    def add(self, entry: Dict[str, Any]) -> None:
        idx = len(self.entries)
        self.entries.append(entry)
        for name in _entry_names(entry):
            kind = entry["entity_type"] if entry["entity_type"] in ("person", "company") else "company"
            for tokens in (name_tokens(name, kind), name_tokens(name, "person" if entry["entity_type"] == "unknown" else kind)):
                for tok in tokens:
                    if len(tok) < 2:
                        continue
                    self._token_index.setdefault(tok, set()).add(idx)
            self.total_alias_rows += 1
        for ident in entry.get("identifiers") or []:
            norm = normalize_id_value(ident.get("value", ""))
            if len(norm) >= MIN_ID_MATCH_LENGTH:
                self._id_index.setdefault(norm, set()).add(idx)

    def __len__(self) -> int:
        return len(self.entries)

    def _kind_compatible(self, entity_kind: str, entry_type: str) -> bool:
        if entry_type in ("other",):
            return False
        if entry_type == "unknown":
            return True
        return entity_kind == entry_type

    def search(
        self, entity_kind: str, names: Sequence[str], identifiers: Optional[Sequence[Dict[str, Any]]] = None,
        *, min_score: float = 80.0, max_matches: int = 10, countries: Optional[Sequence[str]] = None,
    ) -> List[Dict[str, Any]]:
        query_names = [n for n in dedupe_strings(names, 80) if name_tokens(n, entity_kind)]
        if not query_names and not identifiers:
            return []
        candidates: Set[int] = set()
        token_sets: List[Set[int]] = []
        for qname in query_names:
            for tok in name_tokens(qname, entity_kind):
                bucket = self._token_index.get(tok)
                if bucket:
                    token_sets.append(bucket)
        token_sets.sort(key=len)
        for bucket in token_sets:
            candidates.update(bucket)
            if len(candidates) >= 6000:
                break
        # Coincidencia directa por identificador normalizado (>= MIN_ID_MATCH_LENGTH).
        id_candidates: Set[int] = set()
        for ident in identifiers or []:
            norm = normalize_id_value(ident.get("value", ""))
            if len(norm) >= MIN_ID_MATCH_LENGTH:
                hit = self._id_index.get(norm)
                if hit:
                    id_candidates.update(hit)
        candidates.update(id_candidates)
        if not candidates:
            return []
        matches: List[Dict[str, Any]] = []
        for idx in candidates:
            entry = self.entries[idx]
            if not self._kind_compatible(entity_kind, entry["entity_type"]):
                continue
            best: Optional[Tuple[float, str, str, bool, str]] = None
            id_match, matched_ns, _matched_val = compare_identifiers(
                identifiers or [],
                entry.get("identifiers") or [],
            )
            matched_qname = query_names[0] if query_names else entry["primary_name"]
            if id_match:
                best = (100.0, "identifier", entry["primary_name"], True, matched_ns)
            else:
                for qname in query_names:
                    for ename in _entry_names(entry):
                        score, label = name_similarity(qname, ename, entity_kind)
                        if score >= min_score and (best is None or score > best[0]):
                            is_alias = ename != entry["primary_name"]
                            best = (score, label, ename, is_alias, "")
                            matched_qname = qname
            if best is None:
                continue
            score, label, matched_name, is_alias, matched_ns = best
            if score < min_score:
                continue
            decision = evaluate_match_decision(
                entity_name=matched_qname,
                entry_name=matched_name,
                entity_kind=entity_kind,
                score=score,
                match_type=label,
                identifier_matched=id_match,
                matched_namespace=matched_ns,
                entity_countries=countries or (),
                entry_countries=entry.get("countries") or (),
                min_score=min_score,
            )
            homonym = "high" if entity_kind == "person" and not id_match else ("medium" if not id_match else "low")
            matches.append({
                "source": entry["source"],
                "list_type": entry["list_type"],
                "entity_type": entry["entity_type"],
                "entry": entry,
                "match_score": round(float(score), 1),
                "match_type": label,
                "matched_name": matched_name,
                "matched_alias": bool(is_alias) and label != "identifier",
                "identifier_match": bool(id_match),
                "homonym_risk": homonym,
                "bucket": decision.bucket,
                "reason_codes": list(decision.reason_codes),
                "token_jaccard": decision.jaccard,
                "requires_human_review": True,
            })
        matches.sort(key=lambda m: (-m["match_score"], 0 if m["list_type"] == "sanctions" else 1, m["entry"]["source"], m["entry"]["primary_name"]))
        return matches[:max_matches]


# ---------------------------------------------------------------------------
# Cliente HTTP con cache, reintentos y limite de tasa
# ---------------------------------------------------------------------------

SESSION_FACTORY: Callable[[], Any] = requests.Session


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _monotonic() -> float:
    return time.monotonic()


def _now_epoch() -> float:
    return time.time()


@dataclass
class HttpResponse:
    ok: bool
    status: int = 0
    content: bytes = b""
    url: str = ""
    error: str = ""
    from_cache: bool = False
    stale: bool = False
    fetched_at: str = ""
    content_type: str = ""
    sha256: str = ""
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False


def _build_url(url: str, params: Optional[Dict[str, Any]] = None) -> str:
    if not params:
        return url
    safe_params: Dict[str, Any] = {}
    for k, v in params.items():
        if str(k).lower() in {"api_key", "apikey", "access_key", "secret"}:
            continue
        safe_params[k] = v
    try:
        prepared = requests.Request("GET", url, params=safe_params).prepare()
        return prepared.url or url
    except Exception:
        query = urllib.parse.urlencode([(str(k), str(v)) for k, v in safe_params.items()], doseq=True)
        return f"{url}?{query}" if query else url


class HttpClient:
    def __init__(
        self,
        cache_dir: Path,
        *,
        timeout: float = 20.0,
        retries: int = 2,
        cache_ttl_hours: float = 12.0,
        offline: bool = False,
        contact: str = "",
        user_agent: Optional[str] = None,
        session: Optional[Any] = None,
        max_bytes: int = 96 * 1024 * 1024,
        backoff_base: float = 1.0,
        sleep_func: Optional[Callable[[float], None]] = None,
        monotonic_func: Optional[Callable[[], float]] = None,
        now_func: Optional[Callable[[], float]] = None,
        bypass_cache: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.http_cache_dir = self.cache_dir / "http"
        self.http_cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = float(timeout)
        self.retries = int(retries)
        self.cache_ttl_hours = float(cache_ttl_hours)
        self.offline = bool(offline)
        self.max_bytes = int(max_bytes)
        self.backoff_base = float(backoff_base)
        self.bypass_cache = bool(bypass_cache)
        self.sleep_func = sleep_func or (lambda s: _sleep(s))
        self.monotonic_func = monotonic_func or (lambda: _monotonic())
        self.now_func = now_func or (lambda: _now_epoch())
        if user_agent:
            self.user_agent = user_agent
        elif contact:
            self.user_agent = f"{DEFAULT_USER_AGENT}; contact: {clean_text(contact, 160)}"
        else:
            self.user_agent = DEFAULT_USER_AGENT
        self.session = session if session is not None else SESSION_FACTORY()
        try:
            self.session.headers.update({"User-Agent": self.user_agent, "Accept": "*/*"})
        except Exception:
            pass
        self.min_intervals: Dict[str, float] = {}
        self._last_request: Dict[str, float] = {}

    def close(self) -> None:
        try:
            if hasattr(self.session, "close"):
                self.session.close()
        except Exception:
            pass

    def set_min_interval(self, host_fragment: str, seconds: float) -> None:
        if seconds and seconds > 0:
            self.min_intervals[host_fragment.lower()] = float(seconds)

    def _cache_paths(self, key: str) -> Tuple[Path, Path]:
        return self.http_cache_dir / f"{key}.bin.gz", self.http_cache_dir / f"{key}.json"

    def _read_cache(self, key: str) -> Optional[Dict[str, Any]]:
        bin_path, meta_path = self._cache_paths(key)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                return None
            if not isinstance(meta.get("fetched_epoch"), (int, float)):
                return None
            content = gzip.decompress(bin_path.read_bytes())
            if not isinstance(content, (bytes, bytearray)):
                return None
            raw = bytes(content)
            expected_sha = str(meta.get("sha256") or "")
            actual_sha = sha256_bytes(raw)
            if expected_sha and actual_sha != expected_sha:
                return None
            meta.setdefault("sha256", actual_sha)
            return {"meta": meta, "content": raw}
        except (OSError, ValueError, TypeError, gzip.BadGzipFile, EOFError, zlib.error):
            return None

    def _write_cache(
        self, key: str, full_url: str, content: bytes, content_type: str,
        *, etag: str = "", last_modified: str = "",
    ) -> str:
        fetched_epoch = float(self.now_func())
        fetched_at = iso_utc(datetime.fromtimestamp(fetched_epoch, tz=timezone.utc))
        meta = {
            "url": full_url, "fetched_epoch": fetched_epoch, "fetched_at": fetched_at,
            "status": 200, "content_type": clean_text(content_type, 120), "size": len(content),
            "sha256": sha256_bytes(content), "etag": etag, "last_modified": last_modified,
        }
        bin_path, meta_path = self._cache_paths(key)
        try:
            self.http_cache_dir.mkdir(parents=True, exist_ok=True)
            tmp_bin = bin_path.with_name(bin_path.name + f".tmp{os.getpid()}")
            with gzip.open(tmp_bin, "wb", compresslevel=6) as fh:
                fh.write(content)
            os.replace(tmp_bin, bin_path)
            tmp_meta = meta_path.with_name(meta_path.name + f".tmp{os.getpid()}")
            tmp_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_meta, meta_path)
        except OSError:
            pass
        return fetched_at

    def _throttle(self, full_url: str) -> None:
        try:
            host = urllib.parse.urlsplit(full_url).netloc.lower()
        except ValueError:
            host = ""
        if not host:
            return
        interval = 0.0
        for fragment, seconds in self.min_intervals.items():
            if fragment and fragment in host:
                interval = max(interval, seconds)
        if interval <= 0:
            return
        now = self.monotonic_func()
        last = self._last_request.get(host)
        if last is not None:
            wait = interval - (now - last)
            if wait > 0:
                self.sleep_func(wait)
        self._last_request[host] = self.monotonic_func()

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        merged = {"User-Agent": self.user_agent, "Accept": "*/*"}
        if extra:
            for k, v in extra.items():
                merged[str(k)] = str(v)
        return merged

    @staticmethod
    def _read_limited(resp: Any, max_bytes: int) -> Tuple[Optional[bytes], str]:
        headers = getattr(resp, "headers", None) or {}
        try:
            declared = headers.get("Content-Length") or headers.get("content-length")
            if declared is not None and str(declared).isdigit() and int(declared) > max_bytes:
                return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
        except Exception:
            pass
        iter_content = getattr(resp, "iter_content", None)
        try:
            if callable(iter_content):
                chunks: List[bytes] = []
                total = 0
                for chunk in iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8", errors="replace")
                    total += len(chunk)
                    if total > max_bytes:
                        return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
                    chunks.append(chunk)
                return b"".join(chunks), ""
            content = getattr(resp, "content", b"") or b""
            if isinstance(content, str):
                content = content.encode("utf-8", errors="replace")
            if len(content) > max_bytes:
                return None, f"respuesta excede el tamano maximo permitido ({max_bytes} bytes)"
            return bytes(content), ""
        except Exception as exc:
            return None, f"error leyendo respuesta: {safe_error(exc)}"

    def _retry_after_seconds(self, resp: Any) -> Optional[float]:
        headers = getattr(resp, "headers", None) or {}
        for key in ("Retry-After", "retry-after"):
            if key in headers:
                raw = clean_text(headers.get(key), 40)
                try:
                    val = float(raw)
                    return max(0.0, min(val, 120.0))
                except ValueError:
                    dt = parse_utc_datetime(raw)
                    if dt is not None:
                        return max(0.0, min((dt - datetime.now(timezone.utc)).total_seconds(), 120.0))
        return None

    def request(
        self,
        url: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cache_ttl_hours: Optional[float] = None,
        max_bytes: Optional[int] = None,
        source: str = "",
        allow_stale: bool = True,
        bypass_cache: Optional[bool] = None,
        cache_namespace: str = "",
    ) -> HttpResponse:
        del source  # reservado para telemetria/logs; no se persiste PII adicional
        ttl_hours = self.cache_ttl_hours if cache_ttl_hours is None else float(cache_ttl_hours)
        limit = self.max_bytes if max_bytes is None else int(max_bytes)
        full_url = _build_url(url, params)
        if not is_http_url(url):
            return HttpResponse(
                ok=False, status=0, url=clean_text(url, 300),
                error="esquema URL no permitido (solo http/https)",
                fetched_at=iso_utc(datetime.fromtimestamp(float(self.now_func()), tz=timezone.utc)),
            )
        key_material = (cache_namespace + "\n" if cache_namespace else "") + full_url
        key = sha256_text(key_material)
        now = float(self.now_func())
        ttl_seconds = max(0.0, ttl_hours) * 3600.0
        cached = self._read_cache(key)
        skip_fresh = self.bypass_cache if bypass_cache is None else bool(bypass_cache)
        if cached is not None:
            meta = cached["meta"]
            age = now - float(meta.get("fetched_epoch", 0.0))
            fresh = age <= ttl_seconds and not skip_fresh
            if self.offline or fresh:
                return HttpResponse(
                    ok=True, status=200, content=cached["content"], url=full_url,
                    from_cache=True, stale=(age > ttl_seconds),
                    fetched_at=clean_text(meta.get("fetched_at", ""), 40),
                    content_type=clean_text(meta.get("content_type", ""), 120),
                    sha256=str(meta.get("sha256", "")),
                    etag=str(meta.get("etag", "")),
                    last_modified=str(meta.get("last_modified", "")),
                )
        if self.offline:
            return HttpResponse(
                ok=False, status=0, url=full_url, error="sin respuesta en cache (modo offline)",
                fetched_at=iso_utc(datetime.fromtimestamp(now, tz=timezone.utc)),
            )
        extra_headers = dict(headers) if headers else {}
        if cached is not None and not skip_fresh:
            cached_etag = str(cached["meta"].get("etag") or "")
            cached_lm = str(cached["meta"].get("last_modified") or "")
            if cached_etag and "If-None-Match" not in extra_headers:
                extra_headers["If-None-Match"] = cached_etag
            if cached_lm and "If-Modified-Since" not in extra_headers:
                extra_headers["If-Modified-Since"] = cached_lm
        last_error = ""
        last_status = 0
        retryable_failure = False
        attempts = max(0, self.retries) + 1
        for attempt in range(attempts):
            self._throttle(full_url)
            resp = None
            try:
                resp = self.session.get(
                    full_url, headers=self._headers(extra_headers),
                    timeout=(min(10.0, self.timeout), self.timeout), stream=True,
                )
                status = int(getattr(resp, "status_code", 0) or 0)
                content_type = ""
                etag = ""
                last_modified = ""
                try:
                    resp_headers = getattr(resp, "headers", None) or {}
                    content_type = resp_headers.get("Content-Type") or resp_headers.get("content-type") or ""
                    etag = clean_text(resp_headers.get("ETag") or resp_headers.get("etag") or "", 200)
                    last_modified = clean_text(resp_headers.get("Last-Modified") or resp_headers.get("last-modified") or "", 120)
                except Exception:
                    content_type = ""
                if status == 304 and cached is not None:
                    meta = cached["meta"]
                    eff_ctype = content_type or clean_text(meta.get("content_type", ""), 120)
                    eff_etag = etag or str(meta.get("etag", ""))
                    eff_lm = last_modified or str(meta.get("last_modified", ""))
                    fetched_at = self._write_cache(key, full_url, cached["content"], eff_ctype, etag=eff_etag, last_modified=eff_lm)
                    return HttpResponse(
                        ok=True, status=304, content=cached["content"], url=full_url,
                        from_cache=True, stale=False, fetched_at=fetched_at,
                        content_type=clean_text(eff_ctype, 120),
                        sha256=str(meta.get("sha256", "") or sha256_bytes(cached["content"])),
                        etag=eff_etag, last_modified=eff_lm, not_modified=True,
                    )
                if status == 200:
                    content, err = self._read_limited(resp, limit)
                    if content is None:
                        return HttpResponse(
                            ok=False, status=200, url=full_url, error=err or "respuesta invalida",
                            fetched_at=iso_utc(datetime.fromtimestamp(now, tz=timezone.utc)),
                        )
                    fetched_at = self._write_cache(key, full_url, content, content_type, etag=etag, last_modified=last_modified)
                    return HttpResponse(
                        ok=True, status=200, content=content, url=full_url,
                        fetched_at=fetched_at, content_type=clean_text(content_type, 120),
                        sha256=sha256_bytes(content), etag=etag, last_modified=last_modified,
                    )
                last_status = status
                if status == 429 or 500 <= status <= 599:
                    last_error = f"HTTP {status}"
                    retryable_failure = True
                    if attempt < attempts - 1:
                        delay = self._retry_after_seconds(resp)
                        if delay is None:
                            delay = self.backoff_base * (2 ** attempt)
                        self.sleep_func(min(max(delay, 0.0), 120.0))
                        continue
                    break
                # 4xx no reintentable.
                last_error = f"HTTP {status}"
                retryable_failure = False
                break
            except Exception as exc:
                last_error = safe_error(exc)
                retryable_failure = True
                if attempt < attempts - 1:
                    self.sleep_func(min(self.backoff_base * (2 ** attempt), 120.0))
                    continue
                break
            finally:
                if resp is not None and hasattr(resp, "close"):
                    try:
                        resp.close()
                    except Exception:
                        pass
        if cached is not None and allow_stale and (retryable_failure or last_status in (0, 429) or last_status >= 500):
            meta = cached["meta"]
            return HttpResponse(
                ok=True, status=last_status or 200, content=cached["content"], url=full_url,
                from_cache=True, stale=True, error=last_error,
                fetched_at=clean_text(meta.get("fetched_at", ""), 40),
                content_type=clean_text(meta.get("content_type", ""), 120),
                sha256=str(meta.get("sha256", "")),
            )
        return HttpResponse(
            ok=False, status=last_status, url=full_url, error=last_error or "error de red",
            fetched_at=iso_utc(datetime.fromtimestamp(now, tz=timezone.utc)),
        )


def add_source_status(
    statuses: List[Dict[str, Any]], *, source: str, category: str, status: str,
    detail: str = "", items: int = 0, elapsed_ms: int = 0, from_cache: bool = False,
    stale: bool = False, retrieved_at: str = "", url: str = "",
    http_status: Optional[int] = None, snapshot_sha256: str = "",
    snapshot_date: str = "", min_records: int = 0, not_modified_304: bool = False,
) -> Dict[str, Any]:
    status_dict: Dict[str, Any] = {
        "source": clean_text(source, 100),
        "category": category,
        "status": status,
        "detail": clean_text(detail, 500),
        "items": int(items),
        "elapsed_ms": int(elapsed_ms),
        "from_cache": bool(from_cache),
        "stale": bool(stale),
        "retrieved_at": clean_text(retrieved_at, 40),
        "url": safe_url(url, 500),
    }
    if http_status is not None:
        status_dict["http_status"] = int(http_status)
    if snapshot_sha256:
        status_dict["snapshot_sha256"] = str(snapshot_sha256)
    if snapshot_date:
        status_dict["snapshot_date"] = clean_text(snapshot_date, 32)
    if min_records:
        status_dict["min_records"] = int(min_records)
    if not_modified_304:
        status_dict["not_modified_304"] = True
    statuses.append(status_dict)
    return status_dict


def _elapsed_ms(start_monotonic: float) -> int:
    try:
        return int(round((_monotonic() - start_monotonic) * 1000))
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# Parseo XML / RSS / Atom seguro
# ---------------------------------------------------------------------------

def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        tag = tag.rsplit("}", 1)[1]
    if ":" in tag:
        tag = tag.rsplit(":", 1)[1]
    return tag


def _iter_local(elem: Any, name: str) -> List[Any]:
    return [child for child in list(elem) if _local_name(child.tag) == name]


def _first_local(elem: Any, name: str) -> Optional[Any]:
    for child in list(elem):
        if _local_name(child.tag) == name:
            return child
    return None


def _child_text(elem: Any, name: str) -> str:
    child = _first_local(elem, name)
    if child is None:
        child = next((c for c in elem.iter() if c is not elem and _local_name(c.tag) == name), None)
    if child is None:
        return ""
    return clean_text("".join(child.itertext()))


def _attr_ci(elem: Any, name: str) -> str:
    target = name.lower()
    for key, value in (elem.attrib or {}).items():
        if _local_name(key).lower() == target or key.lower() == target:
            return clean_text(value)
    return ""


def parse_xml_bytes(data: bytes, *, max_bytes: int = 96 * 1024 * 1024) -> Any:
    """Parsea XML externo estrictamente con defusedxml (sin fallback a ElementTree)."""
    return parse_xml_strict(data, max_bytes=max_bytes)


def parse_feed_bytes(data: bytes) -> List[Dict[str, str]]:
    root = parse_xml_bytes(data, max_bytes=32 * 1024 * 1024)
    root_name = _local_name(root.tag).lower()
    items: List[Dict[str, str]] = []
    if root_name == "feed":
        entries = _iter_local(root, "entry")
        for entry in entries[:300]:
            title = _child_text(entry, "title")
            link = ""
            for ln in [c for c in list(entry) if _local_name(c.tag) == "link"]:
                rel = _attr_ci(ln, "rel").lower()
                href = _attr_ci(ln, "href")
                if href and rel in ("", "alternate"):
                    link = href
                    break
            if not link:
                link = _child_text(entry, "link")
            description = _child_text(entry, "summary") or _child_text(entry, "content")
            pub = _child_text(entry, "published") or _child_text(entry, "updated")
            source = _child_text(entry, "source")
            items.append({"title": title, "link": link, "description": description, "pub_date": pub, "source": source})
        return items
    # RSS 2.0 / RSS 1.0 (RDF)
    item_elems: List[Any] = []
    if root_name == "rss":
        channel = _first_local(root, "channel")
        if channel is None:
            channel = root
        item_elems = _iter_local(channel, "item")
    else:
        item_elems = [el for el in root.iter() if _local_name(el.tag) == "item"]
    for item in item_elems[:300]:
        title = _child_text(item, "title")
        link = _child_text(item, "link")
        if not link:
            guid_el = _first_local(item, "guid")
            if guid_el is not None:
                guid_text = clean_text("".join(guid_el.itertext()))
                if is_http_url(guid_text):
                    link = guid_text
        description = _child_text(item, "description") or _child_text(item, "encoded")
        pub = _child_text(item, "pubDate") or _child_text(item, "published") or _child_text(item, "updated")
        source = _child_text(item, "source")
        source_url = ""
        src_el = _first_local(item, "source")
        if src_el is not None:
            source_url = _attr_ci(src_el, "url")
        items.append({
            "title": title, "link": link, "description": description, "pub_date": pub,
            "source": source, "source_url": source_url,
        })
    return items


# ---------------------------------------------------------------------------
# Listas de sanciones / watchlists: parseo y carga
# ---------------------------------------------------------------------------

def _ofac_clean(value: Any) -> str:
    text = clean_text(value)
    if text in ("-0-", "-0- ", "0", "---"):
        return ""
    return text


def _decode_bytes(data: bytes, encodings: Sequence[str]) -> str:
    for enc in encodings:
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode(encodings[-1], errors="replace") if encodings else data.decode("utf-8", errors="replace")


def parse_ofac_sdn(sdn_data: bytes, alt_data: Optional[bytes] = None, add_data: Optional[bytes] = None) -> List[Dict[str, Any]]:
    text = _decode_bytes(sdn_data, ("utf-8-sig", "cp1252", "latin-1"))
    rows = csv.reader(io.StringIO(text))
    entries: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for row in rows:
        if len(row) < 3:
            continue
        row = row + [""] * (12 - len(row))
        ent_num = _ofac_clean(row[0])
        name = _ofac_clean(row[1])
        if not ent_num or not name or not ent_num.isdigit():
            continue
        sdn_type = _ofac_clean(row[2]).lower()
        if sdn_type in ("vessel", "aircraft", "ship") or "vessel" in sdn_type or "aircraft" in sdn_type:
            etype = "other"
        elif "individual" in sdn_type:
            etype = "person"
        else:
            # OFAC usa "-0-" (vacio) para entidades juridicas en la columna SDN Type.
            etype = "company"
        program_raw = _ofac_clean(row[3])
        programs = [p.strip(" []") for p in re.split(r"\]\s*\[|\];", program_raw) if p.strip(" []")]
        if not programs and program_raw:
            programs = [program_raw]
        title = _ofac_clean(row[4])
        vessel_flag = _ofac_clean(row[9])
        vessel_owner = _ofac_clean(row[10])
        remarks = _ofac_clean(row[11])
        extra_bits = []
        if title:
            extra_bits.append(f"cargo: {title}")
        if vessel_owner:
            extra_bits.append(f"propietario: {vessel_owner}")
        extra_text = "; ".join(extra_bits)
        full_remarks = "; ".join(x for x in (extra_text, remarks) if x)
        entry = make_watchlist_entry(
            source="ofac_sdn", list_type="sanctions", entity_type=etype, primary_name=name,
            countries=[vessel_flag] if vessel_flag else [], programs=programs,
            remarks=full_remarks, reference=ent_num, url="https://sanctionssearch.ofac.treas.gov/",
        )
        if entry is None:
            continue
        existing = entries.get(ent_num)
        if existing is None:
            entries[ent_num] = entry
            order.append(ent_num)
        else:
            # Fusiona filas duplicadas del mismo ent_num.
            existing["aliases"] = dedupe_strings(existing["aliases"] + entry["aliases"] + ([entry["primary_name"]] if entry["primary_name"].casefold() != existing["primary_name"].casefold() else []), 60)
            existing["programs"] = dedupe_strings(existing["programs"] + entry["programs"], 12)
    if alt_data:
        alt_text = _decode_bytes(alt_data, ("utf-8-sig", "cp1252", "latin-1"))
        for row in csv.reader(io.StringIO(alt_text)):
            if len(row) < 4:
                continue
            row = row + [""] * (5 - len(row))
            ent_num = _ofac_clean(row[0])
            alt_type = _ofac_clean(row[2]).lower()
            alt_name = _ofac_clean(row[3])
            if ent_num not in entries or not alt_name:
                continue
            if alt_type and not any(x in alt_type for x in ("aka", "a.k.a", "fka", "f.k.a", "nka", "n.k.a", "alias")):
                continue
            target = entries[ent_num]
            if alt_name.casefold() != target["primary_name"].casefold() and alt_name.casefold() not in {a.casefold() for a in target["aliases"]}:
                if len(target["aliases"]) < 60:
                    target["aliases"].append(alt_name)
    if add_data:
        add_text = _decode_bytes(add_data, ("utf-8-sig", "cp1252", "latin-1"))
        for row in csv.reader(io.StringIO(add_text)):
            if len(row) < 5:
                continue
            row = row + [""] * (6 - len(row))
            ent_num = _ofac_clean(row[0])
            if ent_num not in entries:
                continue
            parts = [_ofac_clean(row[2]), _ofac_clean(row[3])]
            country = _ofac_clean(row[4])
            address = ", ".join(p for p in parts if p)
            target = entries[ent_num]
            addresses = target.setdefault("addresses", [])
            if address and len(addresses) < 5:
                addresses.append(clean_text(address, 240))
            if country and country not in target["countries"] and len(target["countries"]) < 20:
                target["countries"].append(country)
    return [entries[k] for k in order]


def parse_un_xml(xml_data: bytes) -> List[Dict[str, Any]]:
    root = parse_xml_bytes(xml_data)
    entries: List[Dict[str, Any]] = []
    un_url = "https://scsanctions.un.org/"

    def text_of(elem: Any, name: str) -> str:
        child = _first_local(elem, name)
        if child is None:
            return ""
        return clean_text("".join(child.itertext()))

    individuals_parent = _first_local(root, "INDIVIDUALS")
    if individuals_parent is not None:
        for ind in _iter_local(individuals_parent, "INDIVIDUAL"):
            parts = [text_of(ind, k) for k in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")]
            name = clean_text(" ".join(p for p in parts if p))
            if not name:
                continue
            aliases = []
            for alias_el in _iter_local(ind, "INDIVIDUAL_ALIAS"):
                alias_name = text_of(alias_el, "ALIAS_NAME")
                if alias_name:
                    aliases.append(alias_name)
            dobs = []
            for dob_el in _iter_local(ind, "INDIVIDUAL_DATE_OF_BIRTH"):
                for tag in ("DATE", "YEAR", "FROM_YEAR", "TO_YEAR"):
                    val = text_of(dob_el, tag)
                    if val:
                        dobs.append(val)
            nationalities = [text_of(n, "VALUE") for n in _iter_local(ind, "NATIONALITY") if text_of(n, "VALUE")]
            identifiers = []
            for doc_el in _iter_local(ind, "INDIVIDUAL_DOCUMENT"):
                number = text_of(doc_el, "NUMBER")
                dtype = text_of(doc_el, "TYPE_OF_DOCUMENT") or text_of(doc_el, "TYPE_OF_DOCUMENT2") or "document"
                if number:
                    identifiers.append({"type": dtype, "value": number})
            countries = list(nationalities)
            for addr in _iter_local(ind, "INDIVIDUAL_ADDRESS"):
                c = text_of(addr, "COUNTRY")
                if c:
                    countries.append(c)
            list_type = text_of(ind, "UN_LIST_TYPE")
            reference = text_of(ind, "REFERENCE_NUMBER") or text_of(ind, "DATAID")
            entry = make_watchlist_entry(
                source="un_sc", list_type="sanctions", entity_type="person", primary_name=name,
                aliases=aliases, countries=countries, identifiers=identifiers,
                dates_of_birth=dobs, programs=[list_type] if list_type else [],
                remarks=text_of(ind, "COMMENTS1"), reference=reference, url=un_url,
            )
            if entry is not None:
                entries.append(entry)
    entities_parent = _first_local(root, "ENTITIES")
    if entities_parent is not None:
        for ent in _iter_local(entities_parent, "ENTITY"):
            name = text_of(ent, "FIRST_NAME")
            if not name:
                continue
            aliases = []
            for alias_el in _iter_local(ent, "ENTITY_ALIAS"):
                alias_name = text_of(alias_el, "ALIAS_NAME")
                if alias_name:
                    aliases.append(alias_name)
            countries = []
            for addr in _iter_local(ent, "ENTITY_ADDRESS"):
                c = text_of(addr, "COUNTRY")
                if c:
                    countries.append(c)
            list_type = text_of(ent, "UN_LIST_TYPE")
            reference = text_of(ent, "REFERENCE_NUMBER") or text_of(ent, "DATAID")
            entry = make_watchlist_entry(
                source="un_sc", list_type="sanctions", entity_type="company", primary_name=name,
                aliases=aliases, countries=countries, programs=[list_type] if list_type else [],
                remarks=text_of(ent, "COMMENTS1"), reference=reference, url=un_url,
            )
            if entry is not None:
                entries.append(entry)
    return entries


def _uk_name_from_row(row: Dict[str, str]) -> str:
    """Construye el nombre UK OFSI: personas = Name 1..5 + apellido (Name 6); entidades = Name 6."""
    given = [clean_text(row.get(f"Name {i}", "")) for i in range(1, 6)]
    given = [g for g in given if g]
    family = clean_text(row.get("Name 6", ""))
    designation = fold_text(row.get("Designation Type", ""))
    if "individual" in designation or "person" in designation:
        parts = given + ([family] if family else [])
        return clean_text(" ".join(parts))
    if family:
        return family
    return clean_text(" ".join(given))


def _normalize_uk_dobs(raw: Any) -> List[str]:
    text = clean_text(raw, 80).replace("'", "")
    out: List[str] = []
    for part in re.split(r"[;,]", text):
        part = part.strip()
        if not part:
            continue
        low = part.lower()
        m = re.fullmatch(r"([0-9]{1,2}|dd|xx)/([0-9]{1,2}|mm|xx)/([0-9]{4})", low)
        if m:
            day, month, year = m.groups()
            day_n = int(day) if day.isdigit() else 0
            month_n = int(month) if month.isdigit() else 0
            if month_n > 0 and day_n > 0:
                out.append(f"{year}-{month_n:02d}-{day_n:02d}")
            elif month_n > 0:
                out.append(f"{year}-{month_n:02d}")
            else:
                # Dia y mes desconocidos (00/00/AAAA, dd/mm/AAAA, xx/xx/AAAA): solo ano.
                out.append(year)
            continue
        if re.fullmatch(r"[0-9]{4}", low):
            out.append(low)
            continue
        if "dd" in low or "xx" in low or "yy" in low or "mm/yyyy" in low:
            continue
        out.append(part)
    return dedupe_preserve(out)


def parse_uk_csv(csv_data: bytes) -> List[Dict[str, Any]]:
    text = _decode_bytes(csv_data, ("utf-8-sig", "utf-8", "cp1252", "latin-1"))
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    header_idx = -1
    header: List[str] = []
    for i, row in enumerate(rows[:15]):
        cleaned = [clean_text(c) for c in row]
        if "Unique ID" in cleaned and "Name type" in cleaned:
            header_idx = i
            header = cleaned
            break
    if header_idx < 0:
        raise ValueError("CSV UK OFSI sin cabecera reconocible")
    groups: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for raw in rows[header_idx + 1:]:
        if not raw:
            continue
        if len(raw) < len(header):
            raw = raw + [""] * (len(header) - len(raw))
        row = {header[i]: raw[i] for i in range(len(header)) if header[i]}
        unique_id = clean_text(row.get("Unique ID", "")) or clean_text(row.get("OFSI Group ID", ""))
        name = _uk_name_from_row(row)
        if not unique_id or not name:
            continue
        name_type = fold_text(row.get("Name type", ""))
        group = groups.get(unique_id)
        if group is None:
            group = {
                "primary": [], "primary_variation": [], "aliases": [], "seen_names": set(),
                "designation": "", "type_of_entity": "", "dobs": [], "nationalities": [],
                "addresses": [], "countries": [], "identifiers": [], "programs": [], "remarks": [],
                "reference": unique_id, "un_ref": "",
            }
            groups[unique_id] = group
            order.append(unique_id)
        key = name.casefold()
        if key not in group["seen_names"]:
            group["seen_names"].add(key)
            name_type_norm = re.sub(r"\s+", " ", name_type).strip()
            if name_type_norm == "primary name":
                group["primary"].append(name)
            elif "primary" in name_type_norm:
                group["primary_variation"].append(name)
            else:
                group["aliases"].append(name)
        if not group["designation"]:
            group["designation"] = clean_text(row.get("Designation Type", ""))
        if not group["type_of_entity"]:
            group["type_of_entity"] = clean_text(row.get("Type of entity", ""))
        if not group["un_ref"]:
            group["un_ref"] = clean_text(row.get("UN Reference Number", ""))
        for part in _normalize_uk_dobs(row.get("D.O.B", "")):
            if part not in group["dobs"] and len(group["dobs"]) < 12:
                group["dobs"].append(part)
        for nat in re.split(r"[;]", clean_text(row.get("Nationality(/ies)", ""))):
            nat = clean_text(nat)
            if nat and nat.casefold() not in {n.casefold() for n in group["nationalities"]}:
                group["nationalities"].append(nat)
        birth_country = clean_text(row.get("Country of birth", ""))
        if birth_country and birth_country not in group["countries"] and len(group["countries"]) < 20:
            group["countries"].append(birth_country)
        position = clean_text(row.get("Position", ""), 160)
        position_note = f"cargo: {position}" if position else ""
        if position_note and position_note not in group["remarks"] and len(group["remarks"]) < 12:
            group["remarks"].append(position_note)
        for ident_col, ident_type in (
            ("National Identifier number", "national_id"),
            ("Passport number", "passport"),
            ("Business registration number (s)", "registration"),
            ("IMO number", "imo"),
        ):
            val = clean_text(row.get(ident_col, ""))
            if val and len(val) >= 3 and len(group["identifiers"]) < 30:
                for part in re.split(r";", val):
                    part = clean_text(part)
                    if part and len(normalize_id_value(part)) >= 3:
                        group["identifiers"].append({"type": ident_type, "value": part})
        regime = clean_text(row.get("Regime Name", ""))
        if regime and regime not in group["programs"] and len(group["programs"]) < 12:
            group["programs"].append(regime)
        for rem_col in ("Other Information", "UK Statement of Reasons"):
            rem = clean_text(row.get(rem_col, ""))
            if rem and rem not in group["remarks"] and sum(len(x) for x in group["remarks"]) < 1200:
                group["remarks"].append(rem)
        addr_parts = [clean_text(row.get(f"Address Line {i}", "")) for i in range(1, 7)]
        addr = ", ".join(p for p in addr_parts if p)
        country = clean_text(row.get("Address Country", ""))
        if addr and addr not in group["addresses"] and len(group["addresses"]) < 5:
            group["addresses"].append(clean_text(addr, 240))
        if country and country not in group["countries"] and len(group["countries"]) < 20:
            group["countries"].append(country)
    entries: List[Dict[str, Any]] = []
    for uid in order:
        g = groups[uid]
        prim = g["primary"] or g["primary_variation"] or g["aliases"]
        if not prim:
            continue
        primary = prim[0]
        alias_pool: List[str] = []
        for bucket in ("primary", "primary_variation", "aliases"):
            for alias_name in g[bucket]:
                if alias_name.casefold() != primary.casefold() and alias_name not in alias_pool:
                    alias_pool.append(alias_name)
        aliases = alias_pool
        designation = fold_text(g["designation"])
        if "individual" in designation or "person" in designation:
            etype = "person"
        elif any(k in designation for k in ("ship", "vessel", "aircraft")):
            etype = "other"
        elif "entity" in designation or "organisation" in designation or "organization" in designation or g["type_of_entity"]:
            etype = "company"
        elif g["dobs"] or g["nationalities"]:
            etype = "person"
        else:
            etype = "unknown"
        remarks = "; ".join(g["remarks"])
        if g["addresses"]:
            remarks = (remarks + "; direcciones: " + "; ".join(g["addresses"])).strip("; ")
        if g["un_ref"]:
            remarks = (remarks + f"; UN ref: {g['un_ref']}").strip("; ")
        entry = make_watchlist_entry(
            source="uk_ofsi", list_type="sanctions", entity_type=etype, primary_name=primary,
            aliases=aliases, countries=g["nationalities"] + g["countries"],
            identifiers=g["identifiers"], dates_of_birth=g["dobs"], programs=g["programs"],
            remarks=remarks, reference=uid,
            url="https://www.gov.uk/government/publications/the-uk-sanctions-list",
        )
        if entry is not None:
            entries.append(entry)
    return entries


def parse_eu_fsf_xml(xml_data: bytes) -> List[Dict[str, Any]]:
    root = parse_xml_bytes(xml_data)
    entries: List[Dict[str, Any]] = []
    eu_url = "https://www.sanctionsmap.eu/"
    entity_elems = [el for el in root.iter() if _local_name(el.tag) == "sanctionEntity"]
    for ent in entity_elems:
        reference = _attr_ci(ent, "euReferenceNumber") or _attr_ci(ent, "logicalId")
        subject = _first_local(ent, "subjectType")
        code = _attr_ci(subject, "code").lower() if subject is not None else ""
        if code in ("person", "individual"):
            etype = "person"
        elif code in ("enterprise", "entity", "company"):
            etype = "company"
        else:
            etype = "unknown"
        names: List[Tuple[str, bool]] = []
        for na in _iter_local(ent, "nameAlias"):
            whole = _attr_ci(na, "wholeName")
            if not whole:
                parts = [_attr_ci(na, k) for k in ("firstName", "middleName", "lastName")]
                whole = clean_text(" ".join(p for p in parts if p))
            if whole:
                strong = _attr_ci(na, "strong").lower() == "true"
                names.append((clean_text(whole, 300), strong))
        if not names:
            continue
        strong_names = [n for n, strong in names if strong]
        primary = strong_names[0] if strong_names else names[0][0]
        aliases = [n for n, _ in names if n.casefold() != primary.casefold()]
        programs = []
        for reg in _iter_local(ent, "regulation"):
            prog = _attr_ci(reg, "programme")
            num = _attr_ci(reg, "number")
            if prog:
                programs.append(prog)
            elif num:
                programs.append(num)
        identifiers = []
        for ident in _iter_local(ent, "identification"):
            number = _attr_ci(ident, "number")
            id_type = _attr_ci(ident, "typeDescription") or _attr_ci(ident, "typeCode") or "identification"
            if number:
                identifiers.append({"type": id_type, "value": number})
        dobs = []
        for bd in _iter_local(ent, "birthDate"):
            birthday = _attr_ci(bd, "birthday")
            if not birthday:
                year = _attr_ci(bd, "year")
                month = _attr_ci(bd, "monthOfYear")
                day = _attr_ci(bd, "dayOfMonth")
                if year:
                    if month and day:
                        birthday = f"{year}-{month.zfill(2)}-{day.zfill(2)}"
                    elif month:
                        birthday = f"{year}-{month.zfill(2)}"
                    else:
                        birthday = year
            if birthday:
                dobs.append(birthday)
        countries = []
        for cit in _iter_local(ent, "citizenship"):
            c = _attr_ci(cit, "countryDescription") or _attr_ci(cit, "countryIso2") or _attr_ci(cit, "country")
            if c:
                countries.append(c)
        for addr in _iter_local(ent, "address"):
            c = _attr_ci(addr, "countryDescription") or _attr_ci(addr, "countryIso2") or _attr_ci(addr, "country")
            if c:
                countries.append(c)
        remarks_parts = []
        for remark_el in _iter_local(ent, "remark"):
            rtext = clean_text("".join(remark_el.itertext()))
            if rtext:
                remarks_parts.append(rtext)
        designation = _attr_ci(ent, "designationDetails")
        if designation:
            remarks_parts.append(f"designacion: {designation}")
        entry = make_watchlist_entry(
            source="eu_fsf", list_type="sanctions", entity_type=etype, primary_name=primary,
            aliases=aliases, countries=countries, identifiers=identifiers, dates_of_birth=dobs,
            programs=programs, remarks="; ".join(remarks_parts), reference=reference or "EU",
            url=eu_url,
        )
        if entry is not None:
            entries.append(entry)
    return entries


def _split_semicolon(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [clean_text(v) for v in value if clean_text(v)]
    return [clean_text(p) for p in re.split(r"[;|]", str(value)) if clean_text(p)]


def parse_local_watchlist_file(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        raise ValueError(f"archivo de watchlist local no existe: {path.name}")
    stem = path.stem
    suffix = path.suffix.lower()
    raw_entries: List[Dict[str, Any]] = []
    if suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"JSON local invalido ({path.name}): {safe_error(exc)}")
        if isinstance(data, dict):
            raw_entries = data.get("entries") if isinstance(data.get("entries"), list) else [data]
        elif isinstance(data, list):
            raw_entries = [e for e in data if isinstance(e, dict)]
        else:
            raise ValueError(f"JSON local con estructura no soportada: {path.name}")
        source_default = f"local:{stem}"
        entries = []
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            identifiers = []
            raw_ids = item.get("identifiers") or []
            if isinstance(raw_ids, dict):
                raw_ids = [{"type": k, "value": v} for k, v in raw_ids.items()]
            if isinstance(raw_ids, str):
                raw_ids = _split_semicolon(raw_ids)
            for ident in raw_ids if isinstance(raw_ids, list) else []:
                if isinstance(ident, dict):
                    identifiers.append(ident)
                else:
                    text = clean_text(ident)
                    if ":" in text:
                        t, v = text.split(":", 1)
                        identifiers.append({"type": t.strip(), "value": v.strip()})
                    elif text:
                        identifiers.append({"type": "id", "value": text})
            aliases = item.get("aliases") or []
            if isinstance(aliases, str):
                aliases = _split_semicolon(aliases)
            countries = item.get("countries") or item.get("country") or []
            if isinstance(countries, str):
                countries = _split_semicolon(countries)
            dobs = item.get("dates_of_birth") or item.get("date_of_birth") or item.get("dob") or []
            if isinstance(dobs, str):
                dobs = _split_semicolon(dobs)
            programs = item.get("programs") or item.get("program") or []
            if isinstance(programs, str):
                programs = _split_semicolon(programs)
            entry = make_watchlist_entry(
                source=clean_text(item.get("source") or source_default, 80),
                list_type=clean_text(item.get("list_type") or item.get("type") or "watchlist", 40),
                entity_type=clean_text(item.get("entity_type") or "unknown", 40),
                primary_name=clean_text(item.get("name") or item.get("primary_name") or "", 300),
                aliases=aliases if isinstance(aliases, (list, tuple)) else _split_semicolon(aliases),
                countries=countries if isinstance(countries, (list, tuple)) else _split_semicolon(countries),
                identifiers=identifiers,
                dates_of_birth=dobs if isinstance(dobs, (list, tuple)) else _split_semicolon(dobs),
                programs=programs if isinstance(programs, (list, tuple)) else _split_semicolon(programs),
                remarks=clean_text(item.get("remarks") or item.get("notes") or "", 600),
                reference=clean_text(item.get("reference") or item.get("id") or "", 120),
                url=clean_text(item.get("url") or "", 500),
            )
            if entry is not None:
                entries.append(entry)
        return entries
    if suffix in (".csv", ".tsv"):
        delimiter = "\t" if suffix == ".tsv" else ","
        text = _decode_bytes(path.read_bytes(), ("utf-8-sig", "utf-8", "cp1252", "latin-1"))
        reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
        source_default = f"local:{stem}"
        entries = []
        for row in reader:
            if not isinstance(row, dict):
                continue
            norm_row = {clean_text(k).lower(): (v if v is not None else "") for k, v in row.items() if k is not None}
            name = clean_text(norm_row.get("name") or norm_row.get("primary_name") or "", 300)
            if not name:
                continue
            ids_raw = _split_semicolon(norm_row.get("identifiers") or norm_row.get("identifier") or "")
            identifiers = []
            for text_id in ids_raw:
                if ":" in text_id:
                    t, v = text_id.split(":", 1)
                    identifiers.append({"type": t.strip(), "value": v.strip()})
                else:
                    identifiers.append({"type": "id", "value": text_id})
            entry = make_watchlist_entry(
                source=clean_text(norm_row.get("source") or source_default, 80),
                list_type=clean_text(norm_row.get("list_type") or "watchlist", 40),
                entity_type=clean_text(norm_row.get("entity_type") or "unknown", 40),
                primary_name=name,
                aliases=_split_semicolon(norm_row.get("aliases") or ""),
                countries=_split_semicolon(norm_row.get("countries") or norm_row.get("country") or ""),
                identifiers=identifiers,
                dates_of_birth=_split_semicolon(norm_row.get("date_of_birth") or norm_row.get("dob") or ""),
                programs=_split_semicolon(norm_row.get("programs") or ""),
                remarks=clean_text(norm_row.get("remarks") or "", 600),
                reference=clean_text(norm_row.get("reference") or "", 120),
                url=clean_text(norm_row.get("url") or "", 500),
            )
            if entry is not None:
                entries.append(entry)
        return entries
    raise ValueError(f"formato de watchlist local no soportado: {path.suffix}")


def _validate_xml_payload(resp: HttpResponse, marker: str) -> bytes:
    if not resp.ok:
        raise ValueError(resp.error or f"HTTP {resp.status}")
    if looks_like_html(resp.content):
        raise ValueError("la respuesta es HTML (posible pagina de error o bloqueo)")
    stripped = resp.content.lstrip()
    if not stripped.startswith(b"<"):
        raise ValueError("la respuesta no es XML (posible pagina de error o bloqueo)")
    if marker == "sanctionEntity":
        return validate_eu_fsf_xml(resp.content)
    if marker == "CONSOLIDATED":
        return validate_un_xml(resp.content)
    if marker.encode("utf-8") not in resp.content[:200000]:
        raise ValueError(f"XML sin elemento esperado '{marker}'")
    parse_xml_strict(resp.content, max_bytes=128 * 1024 * 1024)
    return resp.content


def _validate_csv_payload(resp: HttpResponse, marker: str) -> bytes:
    if not resp.ok:
        raise ValueError(resp.error or f"HTTP {resp.status}")
    if looks_like_html(resp.content):
        raise ValueError("la respuesta es HTML (posible pagina de error o bloqueo)")
    if marker == "ofac_sdn":
        return validate_ofac_sdn_csv(resp.content)
    if marker == "Last Updated":
        return validate_uk_ofsi_csv(resp.content)
    sample = resp.content[:8192]
    if marker.encode("utf-8") not in sample and marker.encode("utf-8") not in resp.content[:2_000_000]:
        raise ValueError("la respuesta no parece CSV valido (marcador ausente)")
    return resp.content


def load_watchlists(
    client: HttpClient, cfg: Dict[str, Any], statuses: List[Dict[str, Any]], *,
    enabled_flag: bool = True,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Carga listas oficiales y locales. Devuelve (entradas, findings, resumen)."""
    entries: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    wcfg = cfg["sources"]["watchlists"]
    endpoints = cfg["endpoints"]
    cache_ttl = float(cfg["cache_ttl_hours"])
    summary: Dict[str, Any] = {"sources_enabled": [], "sources_ok": [], "entries_by_source": {}}

    def disabled(name: str, detail: str = "desactivado por configuracion") -> None:
        add_source_status(statuses, source=name, category="watchlist", status="disabled", detail=detail, items=0)

    if not enabled_flag:
        for name in ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf", "opensanctions"):
            disabled(name, "desactivado por --no-watchlists")
        add_source_status(statuses, source="local_watchlist", category="watchlist", status="disabled", detail="desactivado por --no-watchlists")
        return entries, findings, summary

    min_cfg = cfg.get("min_records") or {}

    # --- OFAC SDN ---
    if wcfg.get("ofac_sdn", True):
        summary["sources_enabled"].append("ofac_sdn")
        start = _monotonic()
        min_ofac = max(1, int(min_cfg.get("ofac_sdn", 1)))
        try:
            sdn_resp = client.request(endpoints["ofac_sdn"], cache_ttl_hours=cache_ttl, source="ofac_sdn")
            sdn = _validate_csv_payload(sdn_resp, "ofac_sdn")
            alt_resp = client.request(endpoints["ofac_alt"], cache_ttl_hours=cache_ttl, source="ofac_sdn")
            add_resp = client.request(endpoints["ofac_add"], cache_ttl_hours=cache_ttl, source="ofac_sdn")
            alt_data = alt_resp.content if alt_resp.ok else None
            add_data = add_resp.content if add_resp.ok else None
            parsed = parse_ofac_sdn(sdn, alt_data, add_data)
            if not parsed:
                raise ValueError("SDN sin entradas parseables")
            entries.extend(parsed)
            below_min = len(parsed) < min_ofac
            detail = (
                f"INCOMPLETA: registros por debajo del minimo ({len(parsed)} < {min_ofac})"
                if below_min else ("" if (alt_resp.ok and add_resp.ok) else "AVISO: no se cargaron alias/direcciones OFAC (ALT/ADD no disponibles)")
            )
            from_cache = sdn_resp.from_cache and (alt_resp.from_cache if alt_resp.ok else True) and (add_resp.from_cache if add_resp.ok else True)
            stale = sdn_resp.stale or alt_resp.stale or add_resp.stale
            status = "incomplete" if below_min else ("ok" if (alt_resp.ok and add_resp.ok) else "partial")
            add_source_status(
                statuses, source="ofac_sdn", category="watchlist", status=status,
                detail=detail or "OFAC SDN + alias + direcciones", items=len(parsed),
                elapsed_ms=_elapsed_ms(start), from_cache=from_cache or sdn_resp.from_cache, stale=stale,
                retrieved_at=sdn_resp.fetched_at, url=endpoints["ofac_sdn"],
                http_status=sdn_resp.status, snapshot_sha256=getattr(sdn_resp, "sha256", "") or sha256_bytes(sdn),
                min_records=min_ofac, not_modified_304=bool(getattr(sdn_resp, "not_modified", False)),
            )
            summary["entries_by_source"]["ofac_sdn"] = len(parsed)
            if status == "ok":
                summary["sources_ok"].append("ofac_sdn")
            elif status == "incomplete":
                findings.append(make_raw_finding(
                    "SOURCE_BELOW_MIN_RECORDS", "medium", "coverage_gap",
                    f"Lista OFAC SDN por debajo del umbral minimo ({len(parsed)} < {min_ofac})",
                    {"source": "ofac_sdn", "items": len(parsed), "min_records": min_ofac},
                    source="ofac_sdn", url=endpoints["ofac_sdn"],
                ))
        except Exception as exc:
            add_source_status(
                statuses, source="ofac_sdn", category="watchlist", status="unavailable",
                detail=safe_error(exc), elapsed_ms=_elapsed_ms(start), url=endpoints["ofac_sdn"],
                min_records=min_ofac,
            )
            findings.append(make_raw_finding(
                "SOURCE_UNAVAILABLE", "medium", "coverage_gap",
                f"Lista OFAC SDN no disponible/degradada: {safe_error(exc)}",
                {"source": "ofac_sdn"}, source="ofac_sdn", url=endpoints["ofac_sdn"],
            ))
    else:
        disabled("ofac_sdn")

    # --- UN SC ---
    if wcfg.get("un_sc", True):
        summary["sources_enabled"].append("un_sc")
        start = _monotonic()
        min_un = max(1, int(min_cfg.get("un_sc", 1)))
        try:
            resp = client.request(endpoints["un_sc"], cache_ttl_hours=cache_ttl, source="un_sc")
            xml = _validate_xml_payload(resp, "CONSOLIDATED")
            parsed = parse_un_xml(xml)
            if not parsed:
                raise ValueError("UN SC sin entradas parseables")
            entries.extend(parsed)
            status = "incomplete" if len(parsed) < min_un else "ok"
            add_source_status(
                statuses, source="un_sc", category="watchlist", status=status,
                detail="UN Security Council Consolidated List" if status == "ok" else f"INCOMPLETA ({len(parsed)} < {min_un})",
                items=len(parsed), elapsed_ms=_elapsed_ms(start), from_cache=resp.from_cache, stale=resp.stale,
                retrieved_at=resp.fetched_at, url=endpoints["un_sc"],
                http_status=resp.status, snapshot_sha256=getattr(resp, "sha256", "") or sha256_bytes(xml),
                min_records=min_un, not_modified_304=bool(getattr(resp, "not_modified", False)),
            )
            summary["entries_by_source"]["un_sc"] = len(parsed)
            if status == "ok":
                summary["sources_ok"].append("un_sc")
            else:
                findings.append(make_raw_finding(
                    "SOURCE_BELOW_MIN_RECORDS", "medium", "coverage_gap",
                    f"Lista UN SC por debajo del umbral minimo ({len(parsed)} < {min_un})",
                    {"source": "un_sc", "items": len(parsed), "min_records": min_un},
                    source="un_sc", url=endpoints["un_sc"],
                ))
        except Exception as exc:
            add_source_status(
                statuses, source="un_sc", category="watchlist", status="unavailable",
                detail=safe_error(exc), elapsed_ms=_elapsed_ms(start), url=endpoints["un_sc"],
                min_records=min_un,
            )
            findings.append(make_raw_finding(
                "SOURCE_UNAVAILABLE", "medium", "coverage_gap",
                f"Lista UN SC no disponible/degradada: {safe_error(exc)}",
                {"source": "un_sc"}, source="un_sc", url=endpoints["un_sc"],
            ))
    else:
        disabled("un_sc")

    # --- UK OFSI ---
    if wcfg.get("uk_ofsi", True):
        summary["sources_enabled"].append("uk_ofsi")
        start = _monotonic()
        min_uk = max(1, int(min_cfg.get("uk_ofsi", 1)))
        try:
            resp = client.request(endpoints["uk_ofsi"], cache_ttl_hours=cache_ttl, source="uk_ofsi", max_bytes=128 * 1024 * 1024)
            data = _validate_csv_payload(resp, "Last Updated")
            parsed = parse_uk_csv(data)
            if not parsed:
                raise ValueError("UK OFSI sin entradas parseables")
            entries.extend(parsed)
            status = "incomplete" if len(parsed) < min_uk else "ok"
            add_source_status(
                statuses, source="uk_ofsi", category="watchlist", status=status,
                detail="UK OFSI Consolidated List" if status == "ok" else f"INCOMPLETA ({len(parsed)} < {min_uk})",
                items=len(parsed), elapsed_ms=_elapsed_ms(start), from_cache=resp.from_cache, stale=resp.stale,
                retrieved_at=resp.fetched_at, url=endpoints["uk_ofsi"],
                http_status=resp.status, snapshot_sha256=getattr(resp, "sha256", "") or sha256_bytes(data),
                min_records=min_uk, not_modified_304=bool(getattr(resp, "not_modified", False)),
            )
            summary["entries_by_source"]["uk_ofsi"] = len(parsed)
            if status == "ok":
                summary["sources_ok"].append("uk_ofsi")
            else:
                findings.append(make_raw_finding(
                    "SOURCE_BELOW_MIN_RECORDS", "medium", "coverage_gap",
                    f"Lista UK OFSI por debajo del umbral minimo ({len(parsed)} < {min_uk})",
                    {"source": "uk_ofsi", "items": len(parsed), "min_records": min_uk},
                    source="uk_ofsi", url=endpoints["uk_ofsi"],
                ))
        except Exception as exc:
            add_source_status(
                statuses, source="uk_ofsi", category="watchlist", status="unavailable",
                detail=safe_error(exc), elapsed_ms=_elapsed_ms(start), url=endpoints["uk_ofsi"],
                min_records=min_uk,
            )
            findings.append(make_raw_finding(
                "SOURCE_UNAVAILABLE", "medium", "coverage_gap",
                f"Lista UK OFSI no disponible/degradada: {safe_error(exc)}",
                {"source": "uk_ofsi"}, source="uk_ofsi", url=endpoints["uk_ofsi"],
            ))
    else:
        disabled("uk_ofsi")

    # --- EU FSF ---
    if wcfg.get("eu_fsf", True):
        summary["sources_enabled"].append("eu_fsf")
        start = _monotonic()
        min_eu = max(1, int(min_cfg.get("eu_fsf", 1)))
        try:
            resp = client.request(endpoints["eu_fsf"], cache_ttl_hours=cache_ttl, source="eu_fsf", max_bytes=128 * 1024 * 1024)
            xml = _validate_xml_payload(resp, "sanctionEntity")
            parsed = parse_eu_fsf_xml(xml)
            if not parsed:
                raise ValueError("EU FSF sin entidades parseables")
            entries.extend(parsed)
            status = "incomplete" if len(parsed) < min_eu else "ok"
            add_source_status(
                statuses, source="eu_fsf", category="watchlist", status=status,
                detail="EU Consolidated Financial Sanctions List" if status == "ok" else f"INCOMPLETA ({len(parsed)} < {min_eu})",
                items=len(parsed), elapsed_ms=_elapsed_ms(start), from_cache=resp.from_cache, stale=resp.stale,
                retrieved_at=resp.fetched_at, url=endpoints["eu_fsf"],
                http_status=resp.status, snapshot_sha256=getattr(resp, "sha256", "") or sha256_bytes(xml),
                min_records=min_eu, not_modified_304=bool(getattr(resp, "not_modified", False)),
            )
            summary["entries_by_source"]["eu_fsf"] = len(parsed)
            if status == "ok":
                summary["sources_ok"].append("eu_fsf")
            else:
                findings.append(make_raw_finding(
                    "SOURCE_BELOW_MIN_RECORDS", "medium", "coverage_gap",
                    f"Lista EU FSF por debajo del umbral minimo ({len(parsed)} < {min_eu})",
                    {"source": "eu_fsf", "items": len(parsed), "min_records": min_eu},
                    source="eu_fsf", url=endpoints["eu_fsf"],
                ))
        except Exception as exc:
            add_source_status(
                statuses, source="eu_fsf", category="watchlist", status="unavailable",
                detail=safe_error(exc), elapsed_ms=_elapsed_ms(start), url=endpoints["eu_fsf"],
                min_records=min_eu,
            )
            findings.append(make_raw_finding(
                "SOURCE_UNAVAILABLE", "medium", "coverage_gap",
                f"Lista EU FSF no disponible/degradada: {safe_error(exc)}",
                {"source": "eu_fsf"}, source="eu_fsf", url=endpoints["eu_fsf"],
            ))
    else:
        disabled("eu_fsf")

    # --- Listas locales (PEP / watchlists internas) ---
    local_files = wcfg.get("local_files") or []
    if isinstance(local_files, str):
        local_files = [local_files]
    local_any = False
    for raw_path in local_files:
        local_any = True
        path = Path(str(raw_path))
        source_name = f"local:{path.stem}"
        summary["sources_enabled"].append(source_name)
        start = _monotonic()
        try:
            parsed = parse_local_watchlist_file(path)
            entries.extend(parsed)
            add_source_status(
                statuses, source=source_name, category="watchlist", status="ok" if parsed else "partial",
                detail=f"watchlist local ({len(parsed)} entradas)" if parsed else "watchlist local vacia",
                items=len(parsed), elapsed_ms=_elapsed_ms(start),
                url="", retrieved_at=iso_utc(),
            )
            summary["entries_by_source"][source_name] = len(parsed)
            if parsed:
                summary["sources_ok"].append(source_name)
        except Exception as exc:
            add_source_status(
                statuses, source=source_name, category="watchlist", status="unavailable",
                detail=safe_error(exc), elapsed_ms=_elapsed_ms(start),
            )
            findings.append(make_raw_finding(
                "SOURCE_UNAVAILABLE", "low", "coverage_gap",
                f"Watchlist local no disponible ({path.name}): {safe_error(exc)}",
                {"source": source_name}, source=source_name,
            ))
    if not local_any:
        add_source_status(
            statuses, source="local_watchlist", category="watchlist", status="skipped",
            detail="sin listas locales configuradas (PEP/watchlist interna)", items=0,
        )
    summary["local_files_checked"] = len(local_files) if isinstance(local_files, list) else 0
    return entries, findings, summary


def make_raw_finding(
    code: str, severity: str, classification: str, summary: str,
    details: Optional[Dict[str, Any]] = None, *, entity: Optional[Dict[str, Any]] = None,
    source: str = "", url: str = "", retrieved_at: str = "",
    requires_human_review: bool = True,
    bucket: str = "manual_review",
    reason_codes: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    resolved_bucket = "coverage_gap" if classification == "coverage_gap" else bucket
    resolved_reasons = list(reason_codes) if reason_codes is not None else (
        ["WATCHLIST_UNAVAILABLE"] if code == "SOURCE_UNAVAILABLE" else ([code] if code else [])
    )
    return {
        "code": code,
        "severity": severity,
        "classification": classification,
        "bucket": resolved_bucket,
        "reason_codes": dedupe_strings([str(r) for r in resolved_reasons if r], 20),
        "summary": clean_text(summary, 500),
        "details": sanitize_json_value(details or {}),
        "entity_id": entity.get("entity_id") if entity else None,
        "entity_name": entity.get("name") if entity else None,
        "entity_kind": entity.get("kind") if entity else None,
        "source": clean_text(source, 100),
        "url": safe_url(url, 1000),
        "retrieved_at": clean_text(retrieved_at, 40),
        "requires_human_review": bool(requires_human_review),
    }


class SourceRequestError(Exception):
    pass


def _request_json(
    client: HttpClient, url: str, *, params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None, cache_ttl_hours: float = 12.0,
    max_bytes: int = 8 * 1024 * 1024, cache_namespace: str = "",
) -> Tuple[Any, HttpResponse]:
    resp = client.request(
        url, params=params, headers=headers, cache_ttl_hours=cache_ttl_hours,
        max_bytes=max_bytes, cache_namespace=cache_namespace,
    )
    if not resp.ok:
        raise SourceRequestError(f"HTTP {resp.status} {resp.error}".strip())
    text = resp.content.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise SourceRequestError("respuesta JSON vacia")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SourceRequestError(f"respuesta no JSON: {safe_error(exc)}")
    return data, resp


def _norm_alnum(value: Any) -> str:
    return re.sub(r"[^A-Z0-9]", "", fold_text(value).upper())


# ---------------------------------------------------------------------------
# Registro: GLEIF (LEI) y VIES (VAT intracomunitario)
# ---------------------------------------------------------------------------

def _gleif_record_summary(rec: Dict[str, Any]) -> Dict[str, Any]:
    attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}
    entity = attrs.get("entity") if isinstance(attrs.get("entity"), dict) else {}
    reg = attrs.get("registration") if isinstance(attrs.get("registration"), dict) else {}
    legal = entity.get("legalName")
    if isinstance(legal, dict):
        legal_name = clean_text(legal.get("name", ""))
    else:
        legal_name = clean_text(legal or "")
    other_names = []
    for item in entity.get("otherNames") or []:
        if isinstance(item, dict):
            other_names.append(item.get("name", ""))
        elif isinstance(item, str):
            other_names.append(item)
    addr = entity.get("legalAddress") if isinstance(entity.get("legalAddress"), dict) else {}
    address_lines = addr.get("addressLines") if isinstance(addr.get("addressLines"), list) else []
    reg_at = entity.get("registeredAt") if isinstance(entity.get("registeredAt"), dict) else {}
    validated_as: List[str] = []
    if entity.get("registeredAs"):
        validated_as.append(str(entity.get("registeredAs")))
    if reg.get("validatedAs"):
        validated_as.append(str(reg.get("validatedAs")))
    for item in reg.get("otherValidationAuthorities") or []:
        if isinstance(item, dict) and item.get("validatedAs"):
            validated_as.append(str(item.get("validatedAs")))
    legal_form = entity.get("legalForm")
    if isinstance(legal_form, dict):
        legal_form = legal_form.get("id") or ""
    lei = clean_text(rec.get("id") or attrs.get("lei"), 40)
    return {
        "lei": lei,
        "legal_name": legal_name,
        "other_names": dedupe_strings(other_names, 10),
        "entity_status": clean_text(entity.get("status", ""), 40),
        "registration_status": clean_text(reg.get("status", ""), 40),
        "jurisdiction": clean_text(entity.get("jurisdiction", ""), 40),
        "legal_form": clean_text(legal_form, 40),
        "registered_as": clean_text(entity.get("registeredAs", ""), 80),
        "validated_as": dedupe_strings(validated_as, 10),
        "registered_at": clean_text(reg_at.get("id", ""), 80),
        "country": clean_text(addr.get("country", ""), 40),
        "city": clean_text(addr.get("city", ""), 120),
        "address": clean_text(" ".join(str(x) for x in address_lines), 300),
        "creation_date": clean_text(entity.get("creationDate", ""), 40),
        "last_update": clean_text(reg.get("lastUpdateDate", ""), 40),
        "api_url": f"https://api.gleif.org/api/v1/lei-records/{lei}" if lei else "https://www.gleif.org/",
    }


def _best_registry_name_similarity(entity: Dict[str, Any], record: Dict[str, Any], kind: str = "company") -> Tuple[float, str]:
    names = [record.get("legal_name", "")] + list(record.get("other_names") or [])
    best = (0.0, "none")
    for ename in [entity.get("name", "")] + list(entity.get("aliases") or []):
        for rname in names:
            if not rname:
                continue
            score, label = name_similarity(ename, rname, kind)
            if score > best[0]:
                best = (score, label)
    return best


def _extract_leis(company: Dict[str, Any]) -> List[str]:
    leis: List[str] = []
    for ident in company.get("identifiers") or []:
        value = clean_text(ident.get("value", ""), 60).upper()
        itype = fold_text(ident.get("type", ""))
        if "lei" in itype or re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", value):
            if value and value not in leis:
                leis.append(value)
    return leis[:2]


def _fiscal_identifier_values(company: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    for ident in company.get("identifiers") or []:
        value = _norm_alnum(ident.get("value", ""))
        itype = fold_text(ident.get("type", ""))
        if len(value) >= 5 and "lei" not in itype:
            values.append(value)
    return dedupe_preserve(values)


def vat_candidates(company: Dict[str, Any], default_country: str = "ES") -> List[Dict[str, str]]:
    candidates: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    fiscal_types = {"cif", "nif", "vat", "vat_number", "vatnumber", "iva", "uid", "vat_id", "vatid", "nif_cif", "tax_id", "fiscal_id"}
    cc_default = clean_text(company.get("country") or default_country, 2).upper()
    for ident in company.get("identifiers") or []:
        itype = fold_text(ident.get("type", ""))
        if itype not in fiscal_types and "vat" not in itype and "cif" not in itype and "nif" not in itype:
            continue
        parsed = parse_eu_vat(str(ident.get("value", "")), default_country=cc_default)
        if parsed is None:
            continue
        country, number = parsed
        key = (country, number)
        if key in seen:
            continue
        seen.add(key)
        candidates.append({"country": country, "vat": number})
        if len(candidates) >= 5:
            break
    return candidates


def run_registry_checks(
    client: HttpClient, cfg: Dict[str, Any], companies: Sequence[Dict[str, Any]],
    statuses: List[Dict[str, Any]], *, enabled_flag: bool = True,
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    rcfg = cfg.get("registry") or {}
    src_rcfg = (cfg.get("sources") or {}).get("registry") or {}
    endpoints = cfg["endpoints"]
    ttl = float(rcfg.get("cache_ttl_hours", 24.0))
    findings: List[Dict[str, Any]] = []
    results: Dict[str, Dict[str, Any]] = {
        c["entity_id"]: {
            "entity_id": c["entity_id"], "entity_name": c["name"],
            "gleif": {"status": "skipped", "queries": [], "best_match": None},
            "vies": {"status": "skipped", "checks": []},
        }
        for c in companies
    }
    summary: Dict[str, Any] = {"companies_checked": len(companies), "gleif_calls": 0, "vies_calls": 0}

    # ----------------------------- GLEIF -----------------------------
    gleif_enabled = bool(enabled_flag and src_rcfg.get("gleif", True))
    g_start = _monotonic()
    g_ok = 0
    g_err: List[str] = []
    g_from_cache = True
    g_stale = False
    g_retrieved = ""
    g_last_error = ""
    g_items = 0
    if not gleif_enabled:
        add_source_status(
            statuses, source="gleif", category="registry", status="disabled" if enabled_flag else "disabled",
            detail="desactivado por --no-registry" if not enabled_flag else "desactivado por configuracion",
            items=0,
        )
    else:
        max_q = max(1, int(rcfg.get("max_gleif_queries", 30)))
        used = 0
        base_api = endpoints["gleif"].rstrip("/")
        for company in companies:
            if used >= max_q:
                findings.append(make_raw_finding(
                    "REGISTRY_QUERY_LIMIT", "info", "coverage_gap",
                    "Limite de consultas GLEIF alcanzado; parte de las sociedades no se verificaron en GLEIF",
                    {"limit": max_q}, entity=company, source="gleif", url=base_api,
                ))
                break
            cres = results[company["entity_id"]]["gleif"]
            leis = _extract_leis(company)
            if leis:
                for lei in leis:
                    if used >= max_q:
                        break
                    used += 1
                    summary["gleif_calls"] += 1
                    query_rec: Dict[str, Any] = {"query_type": "lei", "query": lei, "status": "error", "detail": "", "from_cache": False, "stale": False, "retrieved_at": ""}
                    try:
                        data, resp = _request_json(client, f"{base_api}/lei-records/{urllib.parse.quote(lei, safe='')}", cache_ttl_hours=ttl, max_bytes=4 * 1024 * 1024)
                        g_ok += 1
                        query_rec.update({"status": "ok", "from_cache": resp.from_cache, "stale": resp.stale, "retrieved_at": resp.fetched_at})
                        g_from_cache = g_from_cache and resp.from_cache
                        g_stale = g_stale or resp.stale
                        if resp.fetched_at and resp.fetched_at > g_retrieved:
                            g_retrieved = resp.fetched_at
                        rec = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else None
                        if rec is None:
                            query_rec["status"] = "not_found"
                            query_rec["detail"] = "GLEIF no devolvio registro para el LEI"
                            findings.append(make_raw_finding(
                                "LEI_NOT_FOUND", "medium", "identity_discrepancy",
                                f"LEI {lei} no localizado en GLEIF para {company['name']}",
                                {"lei": lei}, entity=company, source="gleif", url=f"https://api.gleif.org/api/v1/lei-records/{lei}",
                                retrieved_at=resp.fetched_at,
                            ))
                        else:
                            record = _gleif_record_summary(rec)
                            sim, label = _best_registry_name_similarity(company, record)
                            rec_out = dict(record)
                            rec_out["name_similarity"] = sim
                            rec_out["name_match"] = label
                            cres["best_match"] = rec_out
                            cres["status"] = "found"
                            g_items += 1
                            if sim < 80.0:
                                findings.append(make_raw_finding(
                                    "LEI_NAME_MISMATCH", "high", "identity_discrepancy",
                                    f"El LEI {lei} de GLEIF corresponde a '{record['legal_name']}', que no coincide con {company['name']} (similitud {sim})",
                                    {"lei": lei, "gleif_name": record["legal_name"], "name_similarity": sim},
                                    entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                                ))
                            elif sim < 95.0:
                                findings.append(make_raw_finding(
                                    "LEI_NAME_VARIATION", "low", "registry_check",
                                    f"El nombre en GLEIF para el LEI {lei} varía respecto a {company['name']} (similitud {sim})",
                                    {"lei": lei, "gleif_name": record["legal_name"], "name_similarity": sim},
                                    entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                                    requires_human_review=False,
                                ))
                            if record["entity_status"].upper() != "ACTIVE" or record["registration_status"].upper() not in ("ISSUED", ""):
                                findings.append(make_raw_finding(
                                    "LEI_NOT_ACTIVE", "medium", "registry_check",
                                    f"LEI {lei} de {company['name']} no está activo/vigente (entidad: {record['entity_status'] or 'N/D'}, registro: {record['registration_status'] or 'N/D'})",
                                    {"lei": lei, "entity_status": record["entity_status"], "registration_status": record["registration_status"]},
                                    entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                                ))
                            fiscal_ids = _fiscal_identifier_values(company)
                            if fiscal_ids:
                                registry_ids = {_norm_alnum(x) for x in [record.get("registered_as", "")] + list(record.get("validated_as") or []) if x}
                                if not (registry_ids & set(fiscal_ids)):
                                    findings.append(make_raw_finding(
                                        "REGISTRY_ID_NOT_CORROBORATED", "low", "coverage_gap",
                                        f"Los identificadores fiscales de {company['name']} no figuran en el registro GLEIF del LEI {lei}",
                                        {"lei": lei, "entity_identifiers": fiscal_ids, "gleif_identifiers": sorted(registry_ids)},
                                        entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                                    ))
                    except SourceRequestError as exc:
                        detail = clean_text(str(exc), 200)
                        if "HTTP 404" in detail:
                            g_ok += 1
                            query_rec.update({"status": "not_found", "detail": "LEI no encontrado (HTTP 404)"})
                            findings.append(make_raw_finding(
                                "LEI_NOT_FOUND", "medium", "identity_discrepancy",
                                f"LEI {lei} no localizado en GLEIF (HTTP 404) para {company['name']}",
                                {"lei": lei}, entity=company, source="gleif", url=f"https://api.gleif.org/api/v1/lei-records/{lei}",
                            ))
                        else:
                            query_rec["detail"] = detail
                            g_err.append(detail)
                            g_last_error = detail
                    except Exception as exc:
                        query_rec["detail"] = safe_error(exc)
                        g_err.append(query_rec["detail"])
                        g_last_error = query_rec["detail"]
                    cres["queries"].append(query_rec)
            else:
                if used >= max_q:
                    break
                used += 1
                summary["gleif_calls"] += 1
                qname = clean_company_suffix(company["name"]) or company["name"]
                query_rec = {"query_type": "name", "query": qname, "status": "error", "detail": "", "from_cache": False, "stale": False, "retrieved_at": ""}
                try:
                    data, resp = _request_json(
                        client, f"{base_api}/lei-records",
                        params={"filter[fulltext]": qname, "page[size]": 5},
                        cache_ttl_hours=ttl, max_bytes=6 * 1024 * 1024,
                    )
                    g_ok += 1
                    query_rec.update({"status": "ok", "from_cache": resp.from_cache, "stale": resp.stale, "retrieved_at": resp.fetched_at})
                    g_from_cache = g_from_cache and resp.from_cache
                    g_stale = g_stale or resp.stale
                    if resp.fetched_at and resp.fetched_at > g_retrieved:
                        g_retrieved = resp.fetched_at
                    records = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), list) else []
                    best: Optional[Tuple[float, str, Dict[str, Any]]] = None
                    for rec in records[:10]:
                        if not isinstance(rec, dict):
                            continue
                        record = _gleif_record_summary(rec)
                        sim, label = _best_registry_name_similarity(company, record)
                        if sim >= 80.0 and (best is None or sim > best[0]):
                            best = (sim, label, record)
                    if best is None:
                        query_rec["detail"] = "sin coincidencias por nombre >= 80"
                        query_rec["status"] = "no_match"
                        findings.append(make_raw_finding(
                            "GLEIF_NO_MATCH", "info", "coverage_gap",
                            f"Sin coincidencia de {company['name']} en GLEIF por nombre (puede no disponer de LEI o no estar registrada)",
                            {"query": qname, "candidates": len(records)},
                            entity=company, source="gleif", url=base_api, retrieved_at=resp.fetched_at,
                            requires_human_review=False,
                        ))
                    else:
                        sim, label, record = best
                        rec_out = dict(record)
                        rec_out["name_similarity"] = sim
                        rec_out["name_match"] = label
                        cres["best_match"] = rec_out
                        cres["status"] = "found"
                        g_items += 1
                        if sim < 88.0:
                            findings.append(make_raw_finding(
                                "LEI_NAME_VARIATION", "low", "registry_check",
                                f"Coincidencia GLEIF parcial para {company['name']}: '{record['legal_name']}' (similitud {sim})",
                                {"lei": record["lei"], "gleif_name": record["legal_name"], "name_similarity": sim, "name_match": label},
                                entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                                requires_human_review=False,
                            ))
                        if record["entity_status"].upper() != "ACTIVE" or record["registration_status"].upper() not in ("ISSUED", ""):
                            findings.append(make_raw_finding(
                                "LEI_NOT_ACTIVE", "medium", "registry_check",
                                f"El LEI {record['lei']} candidato de {company['name']} no está activo/vigente (entidad: {record['entity_status'] or 'N/D'}, registro: {record['registration_status'] or 'N/D'})",
                                {"lei": record["lei"], "entity_status": record["entity_status"], "registration_status": record["registration_status"], "name_similarity": sim},
                                entity=company, source="gleif", url=record["api_url"], retrieved_at=resp.fetched_at,
                            ))
                except SourceRequestError as exc:
                    query_rec["detail"] = clean_text(str(exc), 200)
                    g_err.append(query_rec["detail"])
                    g_last_error = query_rec["detail"]
                except Exception as exc:
                    query_rec["detail"] = safe_error(exc)
                    g_err.append(query_rec["detail"])
                    g_last_error = query_rec["detail"]
                cres["queries"].append(query_rec)
        if not companies:
            add_source_status(statuses, source="gleif", category="registry", status="skipped", detail="sin sociedades que verificar", items=0)
        else:
            if g_ok > 0 and not g_err:
                g_status = "ok"
            elif g_ok > 0 and g_err:
                g_status = "partial"
            elif g_err:
                g_status = "unavailable"
            else:
                g_status = "skipped"
            detail = f"GLEIF LEI: {g_ok} consultas correctas" + (f", {len(g_err)} errores: {clean_text(g_err[0], 160)}" if g_err else "")
            add_source_status(
                statuses, source="gleif", category="registry", status=g_status, detail=detail,
                items=g_items, elapsed_ms=_elapsed_ms(g_start), from_cache=g_from_cache if g_ok else False,
                stale=g_stale, retrieved_at=g_retrieved, url=base_api,
            )
            if g_status == "unavailable":
                findings.append(make_raw_finding(
                    "SOURCE_UNAVAILABLE", "low", "coverage_gap",
                    f"Verificación GLEIF no disponible: {g_last_error}", {"source": "gleif"},
                    source="gleif", url=base_api,
                ))
        for company in companies:
            if results[company["entity_id"]]["gleif"]["status"] == "skipped" and results[company["entity_id"]]["gleif"]["queries"]:
                results[company["entity_id"]]["gleif"]["status"] = "checked"

    # ----------------------------- VIES -----------------------------
    vies_enabled = bool(enabled_flag and src_rcfg.get("vies", True))
    v_start = _monotonic()
    v_ok = 0
    v_err: List[str] = []
    v_from_cache = True
    v_stale = False
    v_retrieved = ""
    v_items = 0
    default_country = clean_text(rcfg.get("default_country", "ES"), 2).upper() or "ES"
    if not vies_enabled:
        add_source_status(
            statuses, source="vies", category="registry", status="disabled",
            detail="desactivado por --no-registry" if not enabled_flag else "desactivado por configuracion",
            items=0,
        )
    else:
        max_v = max(1, int(rcfg.get("max_vies_queries", 10)))
        used_v = 0
        base_v = endpoints["vies"].rstrip("/")
        any_candidate = False
        service_unavailable_codes = {"MS_UNAVAILABLE", "TIMEOUT", "SERVER_BUSY", "GLOBAL_MAX_CONCURRENT_REQ", "SERVICE_UNAVAILABLE", "MS_MAX_CONCURRENT_REQ"}
        for company in companies:
            cands = vat_candidates(company, default_country)
            if not cands:
                continue
            any_candidate = True
            cres = results[company["entity_id"]]["vies"]
            for cand in cands:
                if used_v >= max_v:
                    findings.append(make_raw_finding(
                        "REGISTRY_QUERY_LIMIT", "info", "coverage_gap",
                        "Limite de consultas VIES alcanzado; parte de los identificadores fiscales no se validaron",
                        {"limit": max_v}, entity=company, source="vies", url=base_v,
                    ))
                    break
                used_v += 1
                summary["vies_calls"] += 1
                cc, number = cand["country"], cand["vat"]
                check: Dict[str, Any] = {
                    "country": cc, "vat": number, "valid": None, "name": "", "address": "",
                    "user_error": "", "request_date": "", "error": "", "from_cache": False,
                    "stale": False, "retrieved_at": "", "url": "",
                }
                url = f"{base_v}/ms/{cc}/vat/{urllib.parse.quote(number, safe='')}"
                check["url"] = url
                try:
                    data, resp = _request_json(client, url, cache_ttl_hours=ttl, max_bytes=1024 * 1024, headers={"Accept": "application/json"})
                    v_ok += 1
                    check.update({"from_cache": resp.from_cache, "stale": resp.stale, "retrieved_at": resp.fetched_at})
                    v_from_cache = v_from_cache and resp.from_cache
                    v_stale = v_stale or resp.stale
                    if resp.fetched_at and resp.fetched_at > v_retrieved:
                        v_retrieved = resp.fetched_at
                    if not isinstance(data, dict):
                        raise SourceRequestError("respuesta VIES no es objeto JSON")
                    user_error = clean_text(data.get("userError", ""), 80)
                    valid_flag = data.get("isValid")
                    valid = valid_flag if isinstance(valid_flag, bool) else (str(valid_flag).lower() == "true")
                    check["user_error"] = user_error
                    check["name"] = clean_text(data.get("name", ""), 300)
                    check["address"] = clean_text(data.get("address", ""), 300)
                    check["request_date"] = clean_text(data.get("requestDate", ""), 40)
                    if user_error.upper() in service_unavailable_codes or (not valid and user_error.upper() not in ("", "INVALID")):
                        check["valid"] = None
                        check["error"] = f"VIES no disponible: {user_error}"
                        v_err.append(check["error"])
                        findings.append(make_raw_finding(
                            "VAT_CHECK_UNAVAILABLE", "low", "coverage_gap",
                            f"VIES no pudo validar {cc}{number} de {company['name']}: {user_error or 'sin detalle'}",
                            {"country": cc, "vat": number, "user_error": user_error},
                            entity=company, source="vies", url=url, retrieved_at=resp.fetched_at,
                        ))
                        cres["checks"].append(check)
                        continue
                    check["valid"] = bool(valid)
                    cres["checks"].append(check)
                    if valid:
                        v_items += 1
                        findings.append(make_raw_finding(
                            "VAT_VALID", "info", "verification_ok",
                            f"VIES confirma {cc}{number} como válido para {company['name']}",
                            {"country": cc, "vat": number, "vies_name": check["name"]},
                            entity=company, source="vies", url=url, retrieved_at=resp.fetched_at,
                            requires_human_review=False,
                        ))
                        vies_name = check["name"]
                        if vies_name and vies_name.strip(" -") and any(ch.isalpha() for ch in vies_name) and len(vies_name) >= 3:
                            sim, _label = name_similarity(company["name"], vies_name, "company")
                            if sim < 75.0:
                                findings.append(make_raw_finding(
                                    "VAT_NAME_MISMATCH", "low", "identity_discrepancy",
                                    f"El nombre devuelto por VIES para {cc}{number} ('{vies_name}') difiere de {company['name']} (similitud {sim})",
                                    {"country": cc, "vat": number, "vies_name": vies_name, "name_similarity": sim},
                                    entity=company, source="vies", url=url, retrieved_at=resp.fetched_at,
                                ))
                    else:
                        findings.append(make_raw_finding(
                            "VAT_INVALID", "medium", "identity_discrepancy",
                            f"VIES no considera válido el identificador {cc}{number} de {company['name']}",
                            {"country": cc, "vat": number, "user_error": user_error or "INVALID"},
                            entity=company, source="vies", url=url, retrieved_at=resp.fetched_at,
                        ))
                except SourceRequestError as exc:
                    detail = clean_text(str(exc), 200)
                    check["error"] = detail
                    v_err.append(detail)
                    cres["checks"].append(check)
                    findings.append(make_raw_finding(
                        "VAT_CHECK_UNAVAILABLE", "low", "coverage_gap",
                        f"VIES no pudo validar {cc}{number} de {company['name']}: {detail}",
                        {"country": cc, "vat": number, "error": detail},
                        entity=company, source="vies", url=url,
                    ))
                except Exception as exc:
                    check["error"] = safe_error(exc)
                    v_err.append(check["error"])
                    cres["checks"].append(check)
                    findings.append(make_raw_finding(
                        "VAT_CHECK_UNAVAILABLE", "low", "coverage_gap",
                        f"VIES no pudo validar {cc}{number} de {company['name']}: {check['error']}",
                        {"country": cc, "vat": number, "error": check["error"]},
                        entity=company, source="vies", url=url,
                    ))
            cres["status"] = "checked"
            if cres["checks"]:
                valid_checks = [c for c in cres["checks"] if c.get("valid") is True]
                if valid_checks:
                    cres["status"] = "valid"
                elif any(c.get("error") for c in cres["checks"]):
                    cres["status"] = "error"
                else:
                    cres["status"] = "invalid"
        if not companies or not any_candidate:
            add_source_status(
                statuses, source="vies", category="registry", status="skipped",
                detail="sin identificadores fiscales compatibles con VIES (CIF/NIF/VAT UE)",
                items=0,
            )
        else:
            if v_ok > 0 and not v_err:
                v_status = "ok"
            elif v_ok > 0 and v_err:
                v_status = "partial"
            elif v_err:
                v_status = "unavailable"
            else:
                v_status = "skipped"
            add_source_status(
                statuses, source="vies", category="registry", status=v_status,
                detail=f"VIES: {v_ok} consultas correctas, {v_items} válidas" + (f"; {len(v_err)} errores: {clean_text(v_err[0], 160)}" if v_err else ""),
                items=v_items, elapsed_ms=_elapsed_ms(v_start), from_cache=v_from_cache if v_ok else False,
                stale=v_stale, retrieved_at=v_retrieved, url=base_v,
            )
        for company in companies:
            vrec = results[company["entity_id"]]["vies"]
            if vrec["status"] == "skipped" and vrec["checks"]:
                vrec["status"] = "checked"
    return results, findings, summary


# ---------------------------------------------------------------------------
# OpenSanctions (opcional, por entidad)
# ---------------------------------------------------------------------------

def _flatten_prop(value: Any) -> List[str]:
    out: List[str] = []
    if value is None:
        return out
    if isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_flatten_prop(item))
        return out
    if isinstance(value, dict):
        for k, v in value.items():
            out.extend(_flatten_prop(v))
        return out
    text = clean_text(value, 200)
    if text:
        out.append(text)
    return out


def run_opensanctions(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    statuses: List[Dict[str, Any]], *, enabled_flag: bool = True,
) -> Dict[str, List[Dict[str, Any]]]:
    matches_by_entity: Dict[str, List[Dict[str, Any]]] = {e["entity_id"]: [] for e in entities}
    wcfg = cfg["sources"]["watchlists"]
    if not enabled_flag:
        add_source_status(statuses, source="opensanctions", category="watchlist", status="disabled", detail="desactivado por --no-watchlists", items=0)
        return matches_by_entity
    if not wcfg.get("opensanctions", True):
        add_source_status(statuses, source="opensanctions", category="watchlist", status="disabled", detail="desactivado por configuracion", items=0)
        return matches_by_entity
    key = clean_text((cfg.get("api_keys") or {}).get("opensanctions", ""), 200)
    if not key:
        add_source_status(
            statuses, source="opensanctions", category="watchlist", status="skipped",
            detail="API key no configurada (KYB_EDD_OPENSANCTIONS_KEY / OPENSANCTIONS_API_KEY): sin cobertura PEP/OpenSanctions",
            items=0,
        )
        return matches_by_entity
    endpoint = cfg["endpoints"]["opensanctions"]
    ttl = float(cfg["cache_ttl_hours"])
    min_score = float(cfg.get("opensanctions_min_score", 0.6)) * 100.0
    start = _monotonic()
    ok_count = 0
    err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    total_matches = 0
    for entity in entities:
        query = clean_text(entity["name"], 200)
        if not query:
            continue
        try:
            data, resp = _request_json(
                client, endpoint, params={"q": query, "limit": 10},
                headers={"Authorization": f"ApiKey {key}", "Accept": "application/json"},
                cache_ttl_hours=ttl, max_bytes=4 * 1024 * 1024, cache_namespace="opensanctions",
            )
            ok_count += 1
            from_cache_all = from_cache_all and resp.from_cache
            stale_any = stale_any or resp.stale
            if resp.fetched_at and resp.fetched_at > retrieved:
                retrieved = resp.fetched_at
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list):
                results = data if isinstance(data, list) else []
            for res in results:
                if not isinstance(res, dict):
                    continue
                raw_score = res.get("score")
                if isinstance(raw_score, (int, float)):
                    score_pct = float(raw_score) * 100.0 if float(raw_score) <= 1.0 else float(raw_score)
                else:
                    score_pct = 0.0
                if score_pct < min_score:
                    continue
                schema = clean_text(res.get("schema", ""), 60)
                schema_l = fold_text(schema)
                if schema_l == "person":
                    rtype = "person"
                elif schema_l in ("company", "organization", "organisation", "publicbody", "enterprise", "legalentity"):
                    rtype = "company"
                elif schema_l:
                    rtype = "other"
                else:
                    rtype = "unknown"
                if rtype not in ("unknown", entity["kind"]):
                    continue
                props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
                raw_topics: List[Any] = list(res.get("topics") or []) + list(props.get("topics") or [])
                raw_datasets: List[Any] = list(res.get("datasets") or []) + list(props.get("datasets") or [])
                topics = dedupe_strings([clean_text(t, 100).lower() for t in raw_topics if isinstance(t, str)], 30)
                datasets = dedupe_strings([clean_text(d, 100).lower() for d in raw_datasets if isinstance(d, str)], 30)
                ltypes: List[str] = []
                if any("sanction" in t for t in topics + datasets):
                    ltypes.append("sanctions")
                if any(t.startswith("role.pep") or t == "pep" or "politically" in t for t in topics + datasets):
                    ltypes.append("pep")
                if any("debar" in t or t == "worldbank_debarred" for t in topics + datasets):
                    ltypes.append("debarment")
                if any("wanted" in t or "crime" in t or "criminal" in t for t in topics + datasets):
                    ltypes.append("wanted")
                if not ltypes:
                    ltypes.append("watchlist")
                priority = {"sanctions": 0, "pep": 1, "debarment": 2, "wanted": 3, "watchlist": 4}
                ltypes_sorted = sorted(dedupe_strings(ltypes), key=lambda x: priority.get(x, 9))
                countries = []
                for pk in ("country", "nationality", "citizenship", "jurisdiction"):
                    countries.extend(_flatten_prop(props.get(pk)))
                identifiers = []
                for pk in ("idNumber", "registrationNumber", "passportNumber", "taxNumber", "lei", "imoNumber", "cif", "nif"):
                    for val in _flatten_prop(props.get(pk)):
                        identifiers.append({"type": pk, "value": val})
                dobs = _flatten_prop(props.get("birthDate")) + _flatten_prop(props.get("dateOfBirth"))
                prop_names = _flatten_prop(props.get("name"))
                alias_pool: List[Any] = []
                if isinstance(res.get("aliases"), list):
                    alias_pool.extend(res["aliases"])
                for pk in ("weakAlias", "alias"):
                    alias_pool.extend(_flatten_prop(props.get(pk)))
                aliases = dedupe_strings([clean_text(a, 300) for a in alias_pool if isinstance(a, str)], 40)
                name = clean_text(
                    res.get("caption") or res.get("name") or (prop_names[0] if prop_names else "") or query, 300
                )
                if prop_names:
                    aliases = dedupe_strings([a for a in prop_names[1:] if a.casefold() != name.casefold()] + aliases, 40)
                ref_id = clean_text(res.get("id", ""), 120)
                entry = make_watchlist_entry(
                    source="opensanctions", list_type=ltypes_sorted[0], entity_type=rtype if rtype != "other" else "unknown",
                    primary_name=name, aliases=aliases,
                    countries=countries, identifiers=identifiers, dates_of_birth=dobs,
                    programs=topics[:10], remarks=clean_text(res.get("description", "") or "; ".join(topics[:6]), 600),
                    reference=ref_id, url=f"https://www.opensanctions.org/entities/{ref_id}/" if ref_id else "https://www.opensanctions.org/",
                )
                if entry is None:
                    continue
                match = {
                    "source": "opensanctions",
                    "list_type": entry["list_type"],
                    "list_types": ltypes_sorted,
                    "entity_type": entry["entity_type"],
                    "entry": entry,
                    "match_score": round(score_pct, 1),
                    "match_type": "api_result",
                    "matched_name": name,
                    "matched_alias": False,
                    "identifier_match": False,
                    "homonym_risk": "high" if entity["kind"] == "person" else "medium",
                    "requires_human_review": True,
                    "topics": topics,
                    "datasets": datasets,
                }
                matches_by_entity[entity["entity_id"]].append(match)
                total_matches += 1
        except SourceRequestError as exc:
            err_count += 1
            errors.append(clean_text(str(exc), 200))
        except Exception as exc:
            err_count += 1
            errors.append(safe_error(exc))
    for eid in matches_by_entity:
        matches_by_entity[eid].sort(key=lambda m: (-m["match_score"], m["entry"]["primary_name"]))
        matches_by_entity[eid] = matches_by_entity[eid][: int(cfg.get("watchlist_max_matches_per_entity", 10))]
    if ok_count > 0 and err_count == 0:
        status = "ok"
    elif ok_count > 0:
        status = "partial"
    elif err_count > 0:
        status = "unavailable"
    else:
        status = "skipped"
    add_source_status(
        statuses, source="opensanctions", category="watchlist", status=status,
        detail=f"OpenSanctions: {ok_count} consultas correctas, {err_count} errores, {total_matches} resultados" + (f"; {clean_text(errors[0], 140)}" if errors else ""),
        items=total_matches, elapsed_ms=_elapsed_ms(start), from_cache=from_cache_all if ok_count else False,
        stale=stale_any, retrieved_at=retrieved, url=endpoint,
    )
    return matches_by_entity


# ---------------------------------------------------------------------------
# Noticias: plan de consultas, conectores y clasificacion de medios adversos
# ---------------------------------------------------------------------------

def _host_of(url: str) -> str:
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def _iso_or_empty(dt: Optional[datetime]) -> str:
    return iso_utc(dt) if dt is not None else ""


def _news_source_flag(cfg: Dict[str, Any], name: str) -> bool:
    return bool(((cfg.get("sources") or {}).get("news") or {}).get(name, False))


def build_entity_query_names(entity: Dict[str, Any], max_names: int = 2) -> List[str]:
    """Variantes de nombre a consultar (maximo `max_names`, sin duplicados)."""
    candidates: List[str] = []
    aliases = list(entity.get("aliases") or [])
    if entity["kind"] == "company":
        stripped = clean_company_suffix(entity["name"])
        if stripped:
            candidates.append(stripped)
        candidates.extend(aliases)
        candidates.append(entity["name"])
    else:
        # Para personas, el nombre principal va primero; los alias solo como variantes.
        candidates.append(entity["name"])
        candidates.extend(aliases)
    out: List[str] = []
    seen: Set[str] = set()
    for cand in candidates:
        text = clean_text(cand, 200)
        if not text:
            continue
        key = " ".join(name_tokens(text, entity["kind"]))
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(text)
        if len(out) >= max(1, int(max_names)):
            break
    return out


def build_query_plan(entities: Sequence[Dict[str, Any]], cfg: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
    ncfg = cfg.get("news") or {}
    max_names = int(ncfg.get("max_query_names_per_entity", 2))
    max_terms = int(ncfg.get("max_query_terms", 40))
    plan: Dict[str, List[Dict[str, str]]] = {}
    for entity in entities:
        entries: List[Dict[str, str]] = []
        for name in build_entity_query_names(entity, max_names):
            query = build_negative_query(name, max_terms)
            if query:
                entries.append({"name": name, "query": query})
        plan[entity["entity_id"]] = entries
    return plan


def _raw_hit(
    entity_id: str, source: str, query_name: str, title: Any, url: Any,
    published_at: Any = "", snippet: Any = "", source_name: Any = "", language: Any = "",
) -> Optional[Dict[str, Any]]:
    safe = safe_url(url, 2000)
    if not safe:
        return None
    clean_title = strip_html(title, 320)
    if not clean_title:
        return None
    return {
        "entity_id": entity_id,
        "source": clean_text(source, 60),
        "query_name": clean_text(query_name, 200),
        "title": clean_title,
        "url": safe,
        "domain": _host_of(safe),
        "published_at": clean_text(published_at, 40),
        "snippet": strip_html(snippet, 500),
        "source_name": clean_text(source_name, 120),
        "language": clean_text(language, 20),
    }


def _request_text(
    client: HttpClient, url: str, *, params: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None, cache_ttl_hours: float = 12.0,
    max_bytes: int = 8 * 1024 * 1024, cache_namespace: str = "",
) -> Tuple[bytes, HttpResponse]:
    resp = client.request(
        url, params=params, headers=headers, cache_ttl_hours=cache_ttl_hours,
        max_bytes=max_bytes, cache_namespace=cache_namespace,
    )
    if not resp.ok:
        raise SourceRequestError(f"HTTP {resp.status} {resp.error}".strip())
    return resp.content, resp


def parse_gdelt_json(text: str) -> List[Dict[str, Any]]:
    """Parsea la respuesta JSON de GDELT DOC 2.0 (artlist)."""
    raw = (text or "").strip()
    if not raw:
        raise ValueError("respuesta GDELT vacia")
    if not raw.startswith(("{", "[")):
        raise ValueError(f"respuesta GDELT no JSON: {clean_text(raw, 160)}")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"JSON GDELT invalido: {safe_error(exc)}")
    articles: List[Dict[str, Any]] = []
    if isinstance(data, dict):
        raw_list = data.get("articles")
        if isinstance(raw_list, list):
            for art in raw_list[:250]:
                if not isinstance(art, dict):
                    continue
                articles.append({
                    "title": art.get("title", ""),
                    "url": art.get("url", "") or art.get("url_mobile", ""),
                    "seendate": art.get("seendate", ""),
                    "domain": art.get("domain", ""),
                    "language": art.get("language", ""),
                    "sourcecountry": art.get("sourcecountry", ""),
                })
    return articles


def _news_connector_enabled(name: str, enabled_flag: bool, cfg: Dict[str, Any]) -> Tuple[bool, str]:
    if not enabled_flag:
        return False, "desactivado por --no-news"
    if not _news_source_flag(cfg, name):
        return False, "desactivado por configuracion"
    return True, ""


def _news_status_from_counts(ok_count: int, err_count: int) -> str:
    if ok_count > 0 and err_count == 0:
        return "ok"
    if ok_count > 0:
        return "partial"
    if err_count > 0:
        return "unavailable"
    return "skipped"


def fetch_gdelt_news(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    query_plan: Dict[str, List[Dict[str, str]]], statuses: List[Dict[str, Any]],
    findings: List[Dict[str, Any]], *, enabled_flag: bool = True,
    since_dt: datetime, now_dt: datetime,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    enabled, reason = _news_connector_enabled("gdelt", enabled_flag, cfg)
    endpoint = cfg["endpoints"]["gdelt"]
    if not enabled:
        add_source_status(statuses, source="gdelt", category="news", status="disabled", detail=reason, items=0, url=endpoint)
        return hits
    ncfg = cfg.get("news") or {}
    ttl = float(cfg.get("cache_ttl_hours", 12.0))
    max_results = max(1, min(int((ncfg.get("max_results") or {}).get("gdelt", 75)), 250))
    client.set_min_interval("gdeltproject.org", float(ncfg.get("gdelt_min_interval_seconds", 6.0)))
    start = _monotonic()
    ok_count = err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    aborted = False
    for entity in entities:
        if aborted:
            break
        for q in query_plan.get(entity["entity_id"], []):
            if aborted:
                break
            # Ventana anclada al inicio del dia UTC: URL estable durante el dia (cache/offline
            # reutilizables). El exceso de antiguedad se filtra despues en screen_news.
            params = {
                "query": q["query"], "mode": "artlist", "maxrecords": max_results,
                "format": "json", "startdatetime": since_dt.strftime("%Y%m%d") + "000000",
                "sort": "hybridrel",
            }
            try:
                content, resp = _request_text(
                    client, endpoint, params=params, cache_ttl_hours=ttl,
                    max_bytes=8 * 1024 * 1024, cache_namespace="gdelt",
                )
                from_cache_all = from_cache_all and resp.from_cache
                stale_any = stale_any or resp.stale
                if resp.fetched_at and resp.fetched_at > retrieved:
                    retrieved = resp.fetched_at
                articles = parse_gdelt_json(content.decode("utf-8-sig", errors="replace"))
                ok_count += 1
                for art in articles:
                    dt = parse_utc_datetime(art.get("seendate"))
                    hit = _raw_hit(
                        entity["entity_id"], "gdelt", q["name"], art.get("title"), art.get("url"),
                        published_at=_iso_or_empty(dt), snippet="", source_name=art.get("domain", ""),
                        language=art.get("language", ""),
                    )
                    if hit is not None:
                        hits.append(hit)
            except Exception as exc:
                err_count += 1
                detail = safe_error(exc)
                errors.append(detail)
                if "HTTP 429" in detail or "HTTP 403" in detail:
                    aborted = True
    status = _news_status_from_counts(ok_count, err_count)
    detail = f"GDELT DOC 2.0: {ok_count} consultas correctas, {err_count} errores, {len(hits)} articulos"
    if errors:
        detail += f"; ultimo error: {clean_text(errors[-1], 160)}"
    if aborted:
        detail += "; consultas restantes omitidas por limite de tasa/bloqueo"
    add_source_status(
        statuses, source="gdelt", category="news", status=status, detail=detail,
        items=len(hits), elapsed_ms=_elapsed_ms(start), from_cache=from_cache_all if ok_count else False,
        stale=stale_any, retrieved_at=retrieved, url=endpoint,
    )
    if status in ("unavailable", "partial"):
        findings.append(make_raw_finding(
            "SOURCE_UNAVAILABLE", "low", "coverage_gap",
            f"Fuente de noticias GDELT con incidencias ({status}): {clean_text(errors[0] if errors else 'sin detalle', 200)}",
            {"source": "gdelt", "ok_queries": ok_count, "errors": err_count},
            source="gdelt", url=endpoint,
        ))
    return hits


def _split_title_source(title: str) -> Tuple[str, str]:
    text = clean_text(title, 320)
    if " - " in text:
        head, tail = text.rsplit(" - ", 1)
        head = head.strip()
        tail = tail.strip()
        if head and 1 <= len(tail) <= 80 and "/" not in tail:
            return head, tail
    return text, ""


def _feed_hits(
    items: Sequence[Dict[str, str]], *, entity_id: str, source: str, query_name: str,
    strip_suffix: bool = False,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in items:
        title = item.get("title", "")
        source_hint = clean_text(item.get("source", ""), 120)
        if strip_suffix:
            title, suffix = _split_title_source(title)
            source_hint = source_hint or suffix
        link = item.get("link", "")
        dt = parse_utc_datetime(item.get("pub_date"))
        source_url = clean_text(item.get("source_url", ""), 500)
        link_host = _host_of(link)
        src_host = _host_of(source_url) if is_http_url(source_url) else ""
        if "news.google." in link_host and not src_host:
            domain_hint = ""
        else:
            domain_hint = src_host or link_host
        hit = _raw_hit(
            entity_id, source, query_name, title, link, published_at=_iso_or_empty(dt),
            snippet=item.get("description", ""), source_name=source_hint, language="",
        )
        if hit is None:
            continue
        if domain_hint:
            hit["domain"] = domain_hint
        out.append(hit)
    return out


def fetch_google_rss_news(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    query_plan: Dict[str, List[Dict[str, str]]], statuses: List[Dict[str, Any]],
    findings: List[Dict[str, Any]], *, enabled_flag: bool = True,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    enabled, reason = _news_connector_enabled("google_news_rss", enabled_flag, cfg)
    endpoint = cfg["endpoints"]["google_news_rss"]
    if not enabled:
        add_source_status(statuses, source="google_news_rss", category="news", status="disabled", detail=reason, items=0, url=endpoint)
        return hits
    ncfg = cfg.get("news") or {}
    ttl = float(cfg.get("cache_ttl_hours", 12.0))
    editions = ncfg.get("google_news_editions") or [{"hl": "es", "gl": "ES", "ceid": "ES:es"}]
    editions = [e for e in editions if isinstance(e, dict)][:3]
    client.set_min_interval("news.google.", float(ncfg.get("rss_min_interval_seconds", 1.0)))
    start = _monotonic()
    ok_count = err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    aborted = False
    for entity in entities:
        if aborted:
            break
        for q in query_plan.get(entity["entity_id"], []):
            if aborted:
                break
            for edition in editions:
                if aborted:
                    break
                params = {
                    "q": q["query"], "hl": edition.get("hl", "es"),
                    "gl": edition.get("gl", "ES"), "ceid": edition.get("ceid", "ES:es"),
                }
                try:
                    content, resp = _request_text(
                        client, endpoint, params=params, cache_ttl_hours=ttl,
                        max_bytes=4 * 1024 * 1024, cache_namespace="google_news_rss",
                    )
                    ok_count += 1
                    from_cache_all = from_cache_all and resp.from_cache
                    stale_any = stale_any or resp.stale
                    if resp.fetched_at and resp.fetched_at > retrieved:
                        retrieved = resp.fetched_at
                    items = parse_feed_bytes(content)
                    hits.extend(_feed_hits(
                        items, entity_id=entity["entity_id"], source="google_news_rss",
                        query_name=q["name"], strip_suffix=True,
                    ))
                except Exception as exc:
                    err_count += 1
                    detail = safe_error(exc)
                    errors.append(detail)
                    if "HTTP 429" in detail or "HTTP 403" in detail:
                        aborted = True
    status = _news_status_from_counts(ok_count, err_count)
    detail = f"Google News RSS: {ok_count} consultas correctas, {err_count} errores, {len(hits)} articulos"
    if errors:
        detail += f"; ultimo error: {clean_text(errors[-1], 160)}"
    if aborted:
        detail += "; consultas restantes omitidas por limite de tasa/bloqueo"
    add_source_status(
        statuses, source="google_news_rss", category="news", status=status, detail=detail,
        items=len(hits), elapsed_ms=_elapsed_ms(start), from_cache=from_cache_all if ok_count else False,
        stale=stale_any, retrieved_at=retrieved, url=endpoint,
    )
    if status in ("unavailable", "partial"):
        findings.append(make_raw_finding(
            "SOURCE_UNAVAILABLE", "low", "coverage_gap",
            f"Fuente RSS Google News con incidencias ({status}): {clean_text(errors[0] if errors else 'sin detalle', 200)}",
            {"source": "google_news_rss", "ok_queries": ok_count, "errors": err_count},
            source="google_news_rss", url=endpoint,
        ))
    return hits


def fetch_bing_rss_news(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    query_plan: Dict[str, List[Dict[str, str]]], statuses: List[Dict[str, Any]],
    findings: List[Dict[str, Any]], *, enabled_flag: bool = True,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    enabled, reason = _news_connector_enabled("bing_news_rss", enabled_flag, cfg)
    endpoint = cfg["endpoints"]["bing_news_rss"]
    if not enabled:
        add_source_status(statuses, source="bing_news_rss", category="news", status="disabled", detail=reason, items=0, url=endpoint)
        return hits
    ncfg = cfg.get("news") or {}
    ttl = float(cfg.get("cache_ttl_hours", 12.0))
    markets = [clean_text(m, 20) for m in (ncfg.get("bing_markets") or ["es-ES"]) if clean_text(m, 20)][:3]
    if not markets:
        markets = ["es-ES"]
    client.set_min_interval("bing.com/news", float(ncfg.get("rss_min_interval_seconds", 1.0)))
    start = _monotonic()
    ok_count = err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    aborted = False
    for entity in entities:
        if aborted:
            break
        for q in query_plan.get(entity["entity_id"], []):
            if aborted:
                break
            for market in markets:
                if aborted:
                    break
                params = {"q": q["query"], "format": "rss", "mkt": market}
                try:
                    content, resp = _request_text(
                        client, endpoint, params=params, cache_ttl_hours=ttl,
                        max_bytes=4 * 1024 * 1024, cache_namespace="bing_news_rss",
                    )
                    ok_count += 1
                    from_cache_all = from_cache_all and resp.from_cache
                    stale_any = stale_any or resp.stale
                    if resp.fetched_at and resp.fetched_at > retrieved:
                        retrieved = resp.fetched_at
                    items = parse_feed_bytes(content)
                    hits.extend(_feed_hits(
                        items, entity_id=entity["entity_id"], source="bing_news_rss",
                        query_name=q["name"], strip_suffix=False,
                    ))
                except Exception as exc:
                    err_count += 1
                    detail = safe_error(exc)
                    errors.append(detail)
                    if "HTTP 429" in detail or "HTTP 403" in detail:
                        aborted = True
    status = _news_status_from_counts(ok_count, err_count)
    detail = f"Bing News RSS: {ok_count} consultas correctas, {err_count} errores, {len(hits)} articulos"
    if errors:
        detail += f"; ultimo error: {clean_text(errors[-1], 160)}"
    if aborted:
        detail += "; consultas restantes omitidas por limite de tasa/bloqueo"
    add_source_status(
        statuses, source="bing_news_rss", category="news", status=status, detail=detail,
        items=len(hits), elapsed_ms=_elapsed_ms(start), from_cache=from_cache_all if ok_count else False,
        stale=stale_any, retrieved_at=retrieved, url=endpoint,
    )
    if status in ("unavailable", "partial"):
        findings.append(make_raw_finding(
            "SOURCE_UNAVAILABLE", "low", "coverage_gap",
            f"Fuente RSS Bing News con incidencias ({status}): {clean_text(errors[0] if errors else 'sin detalle', 200)}",
            {"source": "bing_news_rss", "ok_queries": ok_count, "errors": err_count},
            source="bing_news_rss", url=endpoint,
        ))
    return hits


def fetch_newsapi_news(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    query_plan: Dict[str, List[Dict[str, str]]], statuses: List[Dict[str, Any]],
    findings: List[Dict[str, Any]], *, enabled_flag: bool = True,
    since_dt: datetime, now_dt: datetime,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    enabled, reason = _news_connector_enabled("newsapi", enabled_flag, cfg)
    endpoint = cfg["endpoints"]["newsapi"]
    if not enabled:
        add_source_status(statuses, source="newsapi", category="news", status="disabled", detail=reason, items=0, url=endpoint)
        return hits
    key = clean_text(((cfg.get("api_keys") or {}).get("newsapi", "")), 200)
    if not key:
        add_source_status(
            statuses, source="newsapi", category="news", status="skipped",
            detail="API key no configurada (KYB_EDD_NEWSAPI_KEY / NEWSAPI_KEY)", items=0, url=endpoint,
        )
        return hits
    ncfg = cfg.get("news") or {}
    ttl = float(cfg.get("cache_ttl_hours", 12.0))
    page_size = max(1, min(int((ncfg.get("max_results") or {}).get("newsapi", 50)), 100))
    start = _monotonic()
    ok_count = err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    aborted = False
    for entity in entities:
        if aborted:
            break
        for q in query_plan.get(entity["entity_id"], []):
            if aborted:
                break
            # 'from' anclado al inicio del dia UTC y sin 'to' (hasta ahora): clave de cache estable el dia.
            params = {
                "q": q["query"], "from": since_dt.strftime("%Y-%m-%d") + "T00:00:00Z",
                "sortBy": "publishedAt", "pageSize": page_size, "searchIn": "title,description",
            }
            try:
                content, resp = _request_text(
                    client, endpoint, params=params,
                    headers={"X-Api-Key": key, "Accept": "application/json"},
                    cache_ttl_hours=ttl, max_bytes=6 * 1024 * 1024, cache_namespace="newsapi",
                )
                try:
                    data = json.loads(content.decode("utf-8-sig", errors="replace"))
                except ValueError as exc:
                    raise SourceRequestError(f"respuesta NewsAPI no JSON: {safe_error(exc)}")
                if not isinstance(data, dict) or data.get("status") != "ok":
                    msg = data.get("message", "") if isinstance(data, dict) else ""
                    raise SourceRequestError(f"NewsAPI error: {clean_text(msg, 160) or 'respuesta invalida'}")
                ok_count += 1
                from_cache_all = from_cache_all and resp.from_cache
                stale_any = stale_any or resp.stale
                if resp.fetched_at and resp.fetched_at > retrieved:
                    retrieved = resp.fetched_at
                for art in data.get("articles") or []:
                    if not isinstance(art, dict):
                        continue
                    dt = parse_utc_datetime(art.get("publishedAt"))
                    src = art.get("source") if isinstance(art.get("source"), dict) else {}
                    hit = _raw_hit(
                        entity["entity_id"], "newsapi", q["name"], art.get("title"), art.get("url"),
                        published_at=_iso_or_empty(dt), snippet=art.get("description") or "",
                        source_name=src.get("name", "") if isinstance(src, dict) else "",
                        language="",
                    )
                    if hit is not None:
                        hits.append(hit)
            except Exception as exc:
                err_count += 1
                detail = safe_error(exc)
                errors.append(detail)
                if any(code in detail for code in ("HTTP 401", "HTTP 403", "HTTP 429")):
                    aborted = True
    status = _news_status_from_counts(ok_count, err_count)
    detail = f"NewsAPI: {ok_count} consultas correctas, {err_count} errores, {len(hits)} articulos"
    if errors:
        detail += f"; ultimo error: {clean_text(errors[-1], 160)}"
    add_source_status(
        statuses, source="newsapi", category="news", status=status, detail=detail,
        items=len(hits), elapsed_ms=_elapsed_ms(start), from_cache=from_cache_all if ok_count else False,
        stale=stale_any, retrieved_at=retrieved, url=endpoint,
    )
    if status in ("unavailable", "partial"):
        findings.append(make_raw_finding(
            "SOURCE_UNAVAILABLE", "low", "coverage_gap",
            f"Fuente NewsAPI con incidencias ({status}): {clean_text(errors[0] if errors else 'sin detalle', 200)}",
            {"source": "newsapi", "ok_queries": ok_count, "errors": err_count},
            source="newsapi", url=endpoint,
        ))
    return hits


def fetch_custom_feeds(
    client: HttpClient, cfg: Dict[str, Any], statuses: List[Dict[str, Any]],
    findings: List[Dict[str, Any]], *, enabled_flag: bool = True,
) -> List[Dict[str, Any]]:
    """Descarga feeds RSS/Atom personalizados (una vez por ejecucion)."""
    items_out: List[Dict[str, Any]] = []
    ncfg = cfg.get("news") or {}
    feeds_cfg = ncfg.get("custom_feeds") or ((cfg.get("sources") or {}).get("news") or {}).get("custom_feeds") or []
    if not enabled_flag:
        add_source_status(statuses, source="custom_feeds", category="news", status="disabled", detail="desactivado por --no-news", items=0)
        return items_out
    if not feeds_cfg:
        add_source_status(statuses, source="custom_feeds", category="news", status="skipped", detail="sin feeds RSS/Atom personalizados configurados", items=0)
        return items_out
    ttl = float(cfg.get("cache_ttl_hours", 12.0))
    rss_interval = float(ncfg.get("rss_min_interval_seconds", 1.0))
    start = _monotonic()
    ok_count = err_count = 0
    errors: List[str] = []
    from_cache_all = True
    stale_any = False
    retrieved = ""
    for raw_feed in feeds_cfg[:20]:
        if isinstance(raw_feed, str):
            url, name = raw_feed, ""
        elif isinstance(raw_feed, dict):
            url, name = str(raw_feed.get("url", "")), clean_text(raw_feed.get("name", ""), 80)
        else:
            continue
        if not is_http_url(url):
            err_count += 1
            errors.append("feed personalizado con URL invalida")
            continue
        host = _host_of(url)
        if host:
            client.set_min_interval(host, rss_interval)
        feed_name = name or host or "feed"
        try:
            content, resp = _request_text(
                client, url, cache_ttl_hours=ttl, max_bytes=4 * 1024 * 1024,
                cache_namespace="custom_feeds",
            )
            parsed_items = parse_feed_bytes(content)
            ok_count += 1
            from_cache_all = from_cache_all and resp.from_cache
            stale_any = stale_any or resp.stale
            if resp.fetched_at and resp.fetched_at > retrieved:
                retrieved = resp.fetched_at
            for item in parsed_items:
                dt = parse_utc_datetime(item.get("pub_date"))
                safe = safe_url(item.get("link", ""), 2000)
                title = strip_html(item.get("title", ""), 320)
                if not safe or not title:
                    continue
                items_out.append({
                    "feed_name": clean_text(feed_name, 120),
                    "feed_url": url,
                    "title": title,
                    "url": safe,
                    "domain": _host_of(safe),
                    "published_at": _iso_or_empty(dt),
                    "snippet": strip_html(item.get("description", ""), 500),
                    "source_name": clean_text(feed_name, 120),
                })
        except Exception as exc:
            err_count += 1
            errors.append(safe_error(exc))
    status = _news_status_from_counts(ok_count, err_count)
    detail = f"Feeds personalizados: {ok_count} correctos, {err_count} errores, {len(items_out)} elementos"
    if errors:
        detail += f"; ultimo error: {clean_text(errors[-1], 160)}"
    add_source_status(
        statuses, source="custom_feeds", category="news", status=status, detail=detail,
        items=len(items_out), elapsed_ms=_elapsed_ms(start),
        from_cache=from_cache_all if ok_count else False, stale=stale_any, retrieved_at=retrieved,
    )
    if status == "unavailable":
        findings.append(make_raw_finding(
            "SOURCE_UNAVAILABLE", "low", "coverage_gap",
            f"Feeds RSS personalizados no disponibles: {clean_text(errors[0] if errors else 'sin detalle', 200)}",
            {"source": "custom_feeds", "errors": err_count}, source="custom_feeds",
        ))
    return items_out


def name_in_text_match(entity: Dict[str, Any], title: str, snippet: str = "") -> Dict[str, Any]:
    """Comprueba si el nombre/alias de la entidad aparece en el texto de la noticia."""
    text = f"{title or ''} {snippet or ''}"
    folded_text = fold_text(text)
    text_tokens = set(re.findall(r"[a-z0-9]+", folded_text))
    joined_text = re.sub(r"[^a-z0-9]", "", folded_text)
    title_folded = fold_text(title or "")
    title_tokens = set(re.findall(r"[a-z0-9]+", title_folded))
    title_joined = re.sub(r"[^a-z0-9]", "", title_folded)
    best: Dict[str, Any] = {"in_title": False, "in_text": False, "score": 0.0, "label": "none"}
    for raw_name in [entity.get("name", "")] + list(entity.get("aliases") or []):
        name = clean_text(raw_name, 200)
        if not name:
            continue
        tokens = name_tokens(name, entity["kind"])
        if not tokens:
            continue
        joined = "".join(tokens)
        in_title = all(tok in title_tokens for tok in tokens)
        if not in_title and len(tokens) >= 2 and len(joined) >= 8 and joined in title_joined:
            in_title = True
        in_text = in_title or all(tok in text_tokens for tok in tokens)
        if not in_text and len(tokens) >= 2 and len(joined) >= 8 and joined in joined_text:
            in_text = True
        if in_title:
            cand = {"in_title": True, "in_text": True, "score": 97.0, "label": "exact"}
        elif in_text:
            cand = {"in_title": False, "in_text": True, "score": 86.0, "label": "partial"}
        else:
            cand = {"in_title": False, "in_text": False, "score": 0.0, "label": "none"}
        if cand["score"] > best["score"]:
            best = cand
    return best


def classify_news_hit(raw: Dict[str, Any], entity: Dict[str, Any]) -> Dict[str, Any]:
    """Clasifica un resultado de noticias y lo normaliza como item del informe."""
    title = strip_html(raw.get("title", ""), 320)
    snippet = strip_html(raw.get("snippet", ""), 500)
    combined = clean_text(f"{title}. {snippet}" if snippet else title, 1200)
    matches = classify_risk_text(f"{title} {snippet}")
    if matches:
        top = matches[0]
        category = top["category"]
        severity = top["severity"]
        categories = dedupe_preserve(m["category"] for m in matches)
        keywords = dedupe_strings([m["keyword"] for m in matches], 12)
        excerpt = build_excerpt(combined, int(top["start"]), int(top["end"]), window=100, max_chars=340)
    else:
        category = "unclassified"
        severity = "low"
        categories = ["unclassified"]
        keywords = []
        excerpt = clean_text(combined, 340)
    pub_dt = parse_utc_datetime(raw.get("published_at"))
    name_match = name_in_text_match(entity, title, snippet)
    return {
        "entity_id": entity["entity_id"],
        "source": clean_text(raw.get("source", ""), 60),
        "sources": [clean_text(raw.get("source", ""), 60)],
        "query_names": [clean_text(raw.get("query_name", ""), 200)] if raw.get("query_name") else [],
        "title": title,
        "url": safe_url(raw.get("url", ""), 2000),
        "domain": clean_text(raw.get("domain", ""), 200),
        "source_name": clean_text(raw.get("source_name", ""), 120),
        "published_at": _iso_or_empty(pub_dt),
        "published_date": pub_dt.strftime("%Y-%m-%d") if pub_dt else "",
        "date_unknown": pub_dt is None,
        "language": clean_text(raw.get("language", ""), 20),
        "snippet": snippet,
        "category": category,
        "categories": categories,
        "severity": severity,
        "risk_keywords": keywords,
        "excerpt": excerpt,
        "name_match": name_match,
        "requires_human_review": True,
    }


def news_coverage_ok(statuses: Sequence[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    ok_sources: List[str] = []
    for st in statuses:
        if st.get("category") == "news" and st.get("status") in ("ok", "partial"):
            ok_sources.append(str(st.get("source", "")))
    return bool(ok_sources), ok_sources


def screen_news(
    client: HttpClient, cfg: Dict[str, Any], entities: Sequence[Dict[str, Any]],
    statuses: List[Dict[str, Any]], findings: List[Dict[str, Any]], *,
    enabled_flag: bool = True, since_days: int = 365, now_dt: Optional[datetime] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """Ejecuta la busqueda de noticias y clasifica/deduplica los resultados por entidad."""
    ncfg = cfg.get("news") or {}
    now_dt = now_dt or datetime.now(timezone.utc)
    since_days = max(1, int(since_days))
    since_dt = now_dt - timedelta(days=since_days)
    plan = build_query_plan(entities, cfg)
    raw_hits: List[Dict[str, Any]] = []
    if not enabled_flag:
        for src_name in ("gdelt", "google_news_rss", "bing_news_rss", "newsapi"):
            add_source_status(
                statuses, source=src_name, category="news", status="disabled",
                detail="desactivado por --no-news", items=0, url=cfg["endpoints"].get(src_name, ""),
            )
        add_source_status(statuses, source="custom_feeds", category="news", status="disabled", detail="desactivado por --no-news", items=0)
    else:
        raw_hits.extend(fetch_gdelt_news(
            client, cfg, entities, plan, statuses, findings, enabled_flag=True,
            since_dt=since_dt, now_dt=now_dt,
        ))
        raw_hits.extend(fetch_google_rss_news(
            client, cfg, entities, plan, statuses, findings, enabled_flag=True,
        ))
        raw_hits.extend(fetch_bing_rss_news(
            client, cfg, entities, plan, statuses, findings, enabled_flag=True,
        ))
        raw_hits.extend(fetch_newsapi_news(
            client, cfg, entities, plan, statuses, findings, enabled_flag=True,
            since_dt=since_dt, now_dt=now_dt,
        ))
        feed_items = fetch_custom_feeds(client, cfg, statuses, findings, enabled_flag=True)
        for feed_item in feed_items:
            for entity in entities:
                nm = name_in_text_match(entity, feed_item["title"], feed_item["snippet"])
                if not nm["in_text"]:
                    continue
                raw_hits.append({
                    "entity_id": entity["entity_id"],
                    "source": f"custom_feed:{feed_item['feed_name']}",
                    "query_name": "",
                    "title": feed_item["title"],
                    "url": feed_item["url"],
                    "domain": feed_item["domain"],
                    "published_at": feed_item["published_at"],
                    "snippet": feed_item["snippet"],
                    "source_name": feed_item["source_name"],
                    "language": "",
                })
    entities_by_id = {e["entity_id"]: e for e in entities}
    max_hits = max(1, int(ncfg.get("max_hits_per_entity", 40)))
    per_entity_raw: Dict[str, List[Dict[str, Any]]] = {e["entity_id"]: [] for e in entities}
    skipped_invalid = 0
    for raw in raw_hits:
        if raw.get("entity_id") in entities_by_id:
            per_entity_raw[raw["entity_id"]].append(raw)
        else:
            skipped_invalid += 1
    news_by_entity: Dict[str, Dict[str, Any]] = {}
    total_items = 0
    for entity in entities:
        eid = entity["entity_id"]
        merged: Dict[str, Dict[str, Any]] = {}
        order: List[str] = []
        dropped_old = dropped_dup = 0
        for raw in per_entity_raw[eid]:
            item = classify_news_hit(raw, entity)
            if not item["url"]:
                skipped_invalid += 1
                continue
            pub_dt = parse_utc_datetime(item["published_at"])
            if pub_dt is not None and pub_dt < since_dt:
                dropped_old += 1
                continue
            key = canonicalize_url(item["url"]) or ("title:" + fold_text(item["title"])[:140])
            existing = merged.get(key)
            if existing is not None:
                dropped_dup += 1
                for s in item["sources"]:
                    if s not in existing["sources"]:
                        existing["sources"].append(s)
                for qn in item["query_names"]:
                    if qn and qn not in existing["query_names"]:
                        existing["query_names"].append(qn)
                if len(item["snippet"]) > len(existing["snippet"]):
                    existing["snippet"] = item["snippet"]
                if existing["date_unknown"] and not item["date_unknown"]:
                    existing["published_at"] = item["published_at"]
                    existing["published_date"] = item["published_date"]
                    existing["date_unknown"] = False
                if SEVERITY_ORDER[item["severity"]] < SEVERITY_ORDER[existing["severity"]]:
                    existing["severity"] = item["severity"]
                    existing["category"] = item["category"]
                    existing["excerpt"] = item["excerpt"]
                for cat in item["categories"]:
                    if cat not in existing["categories"]:
                        existing["categories"].append(cat)
                for kw in item["risk_keywords"]:
                    if kw not in existing["risk_keywords"]:
                        existing["risk_keywords"].append(kw)
                if item["name_match"]["score"] > existing["name_match"]["score"]:
                    existing["name_match"] = item["name_match"]
                continue
            merged[key] = item
            order.append(key)
        items = [merged[k] for k in order]

        def _sort_key(it: Dict[str, Any]) -> Tuple[int, float, str]:
            ts = 0.0
            if it["published_at"]:
                dt = parse_utc_datetime(it["published_at"])
                if dt is not None:
                    ts = dt.timestamp()
            return (SEVERITY_ORDER.get(it["severity"], 9), -ts, fold_text(it["title"]))

        items.sort(key=_sort_key)
        dropped_limit = max(0, len(items) - max_hits)
        items = items[:max_hits]
        for idx, it in enumerate(items, start=1):
            it["news_id"] = f"{eid}-N{idx:02d}"
        total_items += len(items)
        news_by_entity[eid] = {
            "entity_id": eid,
            "entity_name": entity["name"],
            "entity_kind": entity["kind"],
            "items": items,
            "raw_hits": len(per_entity_raw[eid]),
            "unique_hits": len(order),
            "returned_hits": len(items),
            "dropped_old": dropped_old,
            "dropped_duplicate": dropped_dup,
            "dropped_over_limit": dropped_limit,
            "queries": plan.get(eid, []),
        }
    coverage_ok, ok_sources = news_coverage_ok(statuses)
    summary = {
        "enabled": bool(enabled_flag),
        "since_days": since_days,
        "since": iso_utc(since_dt),
        "until": iso_utc(now_dt),
        "raw_hits": len(raw_hits),
        "skipped_invalid": skipped_invalid,
        "items_total": total_items,
        "coverage_ok": coverage_ok,
        "coverage_sources": ok_sources,
        "query_plan": plan,
    }
    return news_by_entity, summary


# ---------------------------------------------------------------------------
# Entrada: resolucion, ejecucion del pipeline KYB y extraccion de entidades
# ---------------------------------------------------------------------------

class EddInputError(Exception):
    """Error de entrada/configuracion del usuario (codigo de salida 2)."""


def _coerce_str_list(raw: Any, max_items: int = 40) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = [clean_text(p, 300) for p in re.split(r"[;|]", raw)]
    elif isinstance(raw, (list, tuple, set)):
        parts = [clean_text(p, 300) for p in raw if isinstance(p, (str, int, float))]
    else:
        return []
    return dedupe_strings([p for p in parts if p], max_items)


def _dedupe_identifiers(identifiers: Iterable[Any]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for ident in identifiers or []:
        if isinstance(ident, dict):
            itype = clean_text(ident.get("type", "id"), 40) or "id"
            value = clean_text(ident.get("value", ""), 80)
        elif isinstance(ident, str):
            itype, value = "id", clean_text(ident, 80)
        else:
            continue
        if not value:
            continue
        key = (fold_text(itype), _norm_alnum(value))
        if key in seen:
            continue
        seen.add(key)
        out.append({"type": itype, "value": value})
        if len(out) >= 20:
            break
    return out


def _coerce_identifiers(raw: Any) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if raw is None:
        return out
    if isinstance(raw, dict):
        for k, v in raw.items():
            vals = v if isinstance(v, (list, tuple, set)) else [v]
            for item in vals:
                if isinstance(item, dict):
                    itype = clean_text(item.get("type") or k, 40)
                    ivalue = clean_text(item.get("value", ""), 80)
                elif isinstance(item, (str, int, float)):
                    itype = clean_text(k, 40)
                    ivalue = clean_text(item, 80)
                else:
                    continue
                if ivalue:
                    out.append({"type": itype or "id", "value": ivalue})
    elif isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, dict):
                itype = clean_text(item.get("type", "id"), 40) or "id"
                ivalue = clean_text(item.get("value", ""), 80)
                if ivalue:
                    out.append({"type": itype, "value": ivalue})
            elif isinstance(item, str):
                text = clean_text(item, 80)
                if ":" in text:
                    t, v = text.split(":", 1)
                    if clean_text(v, 80):
                        out.append({"type": clean_text(t, 40) or "id", "value": clean_text(v, 80)})
                elif text:
                    out.append({"type": "id", "value": text})
    elif isinstance(raw, str):
        for part in re.split(r"[;|]", raw):
            text = clean_text(part, 80)
            if not text:
                continue
            if ":" in text:
                t, v = text.split(":", 1)
                if clean_text(v, 80):
                    out.append({"type": clean_text(t, 40) or "id", "value": clean_text(v, 80)})
            else:
                out.append({"type": "id", "value": text})
    return _dedupe_identifiers(out)


def _looks_like_company_name(name: str) -> bool:
    folded = fold_text(collapse_dotted_abbrev(clean_text(name, 300)))
    tokens = re.findall(r"[a-z0-9]+", folded)
    return bool(tokens and tokens[-1] in LEGAL_SUFFIX_WORDS)


def _seed_company_record(obj: Any, context_role: str = "") -> Optional[Dict[str, Any]]:
    if isinstance(obj, str):
        obj = {"name": obj}
    if not isinstance(obj, dict):
        return None
    name = clean_text(
        obj.get("name") or obj.get("nombre") or obj.get("razon_social")
        or obj.get("company_name") or obj.get("denominacion") or "", 300,
    )
    if not name:
        return None
    aliases = [a for a in _coerce_str_list(obj.get("aliases") or obj.get("alias")) if a.casefold() != name.casefold()]
    identifiers = _dedupe_identifiers(
        _coerce_identifiers(obj.get("identifiers") or obj.get("identificadores"))
        + _coerce_identifiers(obj.get("identifier_values"))
    )
    pct = obj.get("percentage", obj.get("participacion", obj.get("porcentaje")))
    roles: List[Dict[str, Any]] = []
    if context_role:
        roles.append({
            "type": context_role,
            "company": clean_text(obj.get("company") or obj.get("sociedad") or "", 200),
            "percentage": float(pct) if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None,
        })
    raw_domains = obj.get("domains") or obj.get("domain") or obj.get("website") or []
    if isinstance(raw_domains, str):
        raw_domains = [raw_domains]
    domains = dedupe_preserve(
        d for d in (normalize_domain(str(x)) for x in raw_domains if x) if d
    ) if isinstance(raw_domains, list) else []
    incorporation_date = clean_text(obj.get("incorporation_date") or obj.get("fecha_constitucion") or "", 32)
    return {
        "kind": "company", "name": name, "aliases": aliases, "identifiers": identifiers,
        "country": clean_text(obj.get("country") or obj.get("pais") or "", 2).upper(),
        "domains": domains, "incorporation_date": incorporation_date, "roles": roles, "notes": [],
    }


def _seed_person_record(obj: Any, context_role: str = "") -> Optional[Dict[str, Any]]:
    if isinstance(obj, str):
        obj = {"name": obj}
    if not isinstance(obj, dict):
        return None
    names = _coerce_str_list(obj.get("names") or obj.get("nombres"), 10)
    name = clean_text(obj.get("name") or obj.get("primary_name") or obj.get("nombre") or (names[0] if names else ""), 300)
    if not name:
        return None
    aliases = [a for a in _coerce_str_list(obj.get("aliases") or obj.get("alias")) + names
               if a.casefold() != name.casefold()]
    aliases = dedupe_strings(aliases, 20)
    identifiers = _dedupe_identifiers(
        _coerce_identifiers(obj.get("identifiers") or obj.get("identificadores"))
        + _coerce_identifiers(obj.get("identifier_values"))
    )
    pct = obj.get("percentage", obj.get("participacion", obj.get("porcentaje")))
    roles: List[Dict[str, Any]] = []
    raw_roles = obj.get("roles") if isinstance(obj.get("roles"), list) else ([obj.get("role")] if obj.get("role") else [])
    for r in raw_roles:
        if isinstance(r, str):
            roles.append({"type": clean_text(r, 40), "company": "", "percentage": None})
        elif isinstance(r, dict):
            rpct = r.get("percentage")
            roles.append({
                "type": clean_text(r.get("type", ""), 40),
                "company": clean_text(r.get("company") or r.get("counterparty_company_label") or "", 200),
                "percentage": float(rpct) if isinstance(rpct, (int, float)) and not isinstance(rpct, bool) else None,
            })
    if context_role:
        ctx_company = clean_text(obj.get("company") or obj.get("sociedad") or "", 200)
        ctx_pct = float(pct) if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None
        existing = next(
            (r for r in roles if clean_text(r.get("type", ""), 40).casefold() == context_role.casefold()),
            None,
        )
        if existing is not None:
            if not existing.get("company") and ctx_company:
                existing["company"] = ctx_company
            if existing.get("percentage") is None and ctx_pct is not None:
                existing["percentage"] = ctx_pct
        else:
            roles.append({"type": context_role, "company": ctx_company, "percentage": ctx_pct})
    if not roles and (obj.get("cargo") or obj.get("position")):
        roles.append({"type": clean_text(obj.get("cargo") or obj.get("position"), 60), "company": "", "percentage": None})
    return {
        "kind": "person", "name": name, "aliases": aliases[:20], "identifiers": identifiers,
        "country": clean_text(obj.get("country") or obj.get("pais") or "", 2).upper(), "roles": roles, "notes": [],
    }


def load_seed_entities(path: Path) -> Dict[str, List[Dict[str, Any]]]:
    """Carga ficha estructurada aportada por --entities (sociedad, socios, directivos)."""
    if not path.is_file():
        raise EddInputError(f"el archivo --entities no existe: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise EddInputError(f"JSON de --entities invalido: {safe_error(exc)}")
    companies: List[Dict[str, Any]] = []
    persons: List[Dict[str, Any]] = []

    def _add_company(obj: Any, ctx: str = "") -> None:
        rec = _seed_company_record(obj, ctx)
        if rec is not None:
            companies.append(rec)

    def _add_person(obj: Any, ctx: str = "") -> None:
        rec = _seed_person_record(obj, ctx)
        if rec is not None:
            persons.append(rec)

    def _dispatch(obj: Any, default_kind: str = "", ctx: str = "") -> None:
        if isinstance(obj, str):
            kind = default_kind
            if not kind:
                kind = "company" if _looks_like_company_name(obj) else "person"
            (_add_company if kind == "company" else _add_person)(obj, ctx)
            return
        if not isinstance(obj, dict):
            return
        raw_kind = fold_text(obj.get("kind") or obj.get("tipo") or obj.get("type") or "")
        if raw_kind in ("company", "empresa", "sociedad", "organization", "organisation", "entity"):
            kind = "company"
        elif raw_kind in ("person", "persona", "individuo", "individual", "director", "administrador", "socio"):
            kind = "person"
        else:
            kind = default_kind or ("company" if _looks_like_company_name(str(obj.get("name") or obj.get("nombre") or "")) else "person")
        (_add_company if kind == "company" else _add_person)(obj, ctx)

    if isinstance(data, list):
        for item in data:
            _dispatch(item)
    elif isinstance(data, dict):
        comp = data.get("company")
        if isinstance(comp, list):
            for item in comp:
                _add_company(item)
        elif comp is not None:
            _add_company(comp)
        if isinstance(data.get("companies"), list):
            for item in data["companies"]:
                _add_company(item)
        if isinstance(data.get("persons"), list):
            for item in data["persons"]:
                _add_person(item)
        if isinstance(data.get("directors"), list):
            for item in data["directors"]:
                _dispatch(item, default_kind="person", ctx="director")
        if isinstance(data.get("shareholders"), list):
            for item in data["shareholders"]:
                _dispatch(item, default_kind="", ctx="shareholder")
        if isinstance(data.get("entities"), list):
            for item in data["entities"]:
                _dispatch(item)
        for key in ("director", "shareholder"):
            single = data.get(key)
            if isinstance(single, (dict, str)):
                _dispatch(single, default_kind="person" if key == "director" else "", ctx=key)
    else:
        raise EddInputError("JSON de --entities con estructura no soportada (objeto o lista)")
    if not companies and not persons:
        raise EddInputError("el archivo --entities no contiene sociedades ni personas validas (campo 'name' requerido)")
    return {"companies": companies, "persons": persons}


def _is_standalone_ficha_json(data: Any) -> bool:
    if isinstance(data, list):
        return bool(data)
    if not isinstance(data, dict):
        return False
    if isinstance(data.get("entities"), dict):
        return False
    ficha_keys = {"company", "companies", "persons", "directors", "shareholders", "director", "shareholder", "name", "nombre", "razon_social"}
    if isinstance(data.get("entities"), list):
        return True
    return any(k in data for k in ficha_keys)


def load_bundle_file(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise EddInputError(f"no se pudo leer archivo JSON ({path.name}): {safe_error(exc)}")
    if not isinstance(data, dict) or not isinstance(data.get("entities"), dict):
        raise EddInputError(f"el JSON no tiene estructura de analysis_bundle.json (entities): {path.name}")
    integrity = data.get("integrity") if isinstance(data.get("integrity"), dict) else {}
    if integrity.get("redacted_pii_output") or integrity.get("redacted_pii_input"):
        raise EddInputError(
            "El analysis_bundle esta anonimizado (redacted_pii); no es apto para cribado OSINT: "
            "genere el bundle sin --redact-pii para conservar nombres e identificadores reales."
        )
    return data


def extract_entities_from_bundle(bundle: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Extrae sociedades y personas relevantes del analysis_bundle de kyb_analysis."""
    entities = bundle.get("entities") if isinstance(bundle.get("entities"), dict) else {}
    companies_raw = entities.get("companies") if isinstance(entities.get("companies"), list) else []
    persons_raw = entities.get("persons") if isinstance(entities.get("persons"), list) else []
    id_to_key: Dict[str, str] = {}
    for comp in companies_raw:
        if not isinstance(comp, dict):
            continue
        cid = clean_text(comp.get("entity_id", ""), 40)
        ckey = clean_text(comp.get("key", ""), 300) or " ".join(name_tokens(comp.get("name", ""), "company"))
        if cid and ckey:
            id_to_key[cid] = ckey
    linked_ids: Dict[str, List[Dict[str, str]]] = {}
    unlinked_ids: List[Dict[str, str]] = []
    for ident in entities.get("identifiers") or []:
        if not isinstance(ident, dict):
            continue
        itype = clean_text(ident.get("type", "id"), 40) or "id"
        value = clean_text(ident.get("value", ""), 80)
        if not value:
            continue
        targets = []
        for link in ident.get("linked_companies") or []:
            ltext = clean_text(link, 300)
            if not ltext:
                continue
            targets.append(id_to_key.get(ltext, ltext))
        if targets:
            for target in dedupe_preserve(targets):
                linked_ids.setdefault(target, []).append({"type": itype, "value": value})
        else:
            unlinked_ids.append({"type": itype, "value": value})
    companies: List[Dict[str, Any]] = []
    for comp in companies_raw:
        if not isinstance(comp, dict):
            continue
        name = clean_text(comp.get("name", ""), 300)
        if not name:
            continue
        ckey = clean_text(comp.get("key", ""), 300) or " ".join(name_tokens(name, "company"))
        identifiers = _dedupe_identifiers(
            _coerce_identifiers(comp.get("identifier_values"))
            + _coerce_identifiers(comp.get("identifiers"))
            + linked_ids.get(ckey, [])
        )
        aliases = [a for a in _coerce_str_list(comp.get("aliases")) if a.casefold() != name.casefold()]
        companies.append({
            "kind": "company", "name": name, "aliases": aliases, "identifiers": identifiers,
            "country": "", "roles": [], "notes": [],
            "source_files": _coerce_str_list(comp.get("source_files"), 10),
        })
    if companies and unlinked_ids and not companies[0]["identifiers"]:
        # Heuristica conservadora: un unico CIF/NIF/LEI suelto y la primera sociedad sin identificadores
        # (tipicamente la sociedad analizada). Se documenta como candidato a verificar.
        target = companies[0]
        candidates: List[Dict[str, str]] = []
        for cand in unlinked_ids:
            value_norm = _norm_alnum(cand["value"])
            if len(value_norm) < 5:
                continue
            itype_f = fold_text(cand["type"])
            fiscalish = any(k in itype_f for k in ("cif", "nif", "vat", "iva", "tax", "fiscal", "lei"))
            if not fiscalish and not re.fullmatch(r"[A-Z][0-9]{8}[A-Z0-9]?", value_norm) and not re.fullmatch(r"[A-Z0-9]{18}[0-9]{2}", value_norm):
                continue
            candidates.append(cand)
        if len(candidates) == 1:
            cand = candidates[0]
            target["identifiers"].append({"type": cand["type"], "value": cand["value"], "inferred": True})
            target["notes"].append(
                f"identificador {cand['type']} {cand['value']} no vinculado en kyb_analysis; "
                "asignado como candidato a la primera sociedad del analisis (verificar documentalmente)"
            )
    persons: List[Dict[str, Any]] = []
    for person in persons_raw:
        if not isinstance(person, dict):
            continue
        names = _coerce_str_list(person.get("names"), 10)
        name = clean_text(person.get("primary_name") or (names[0] if names else ""), 300)
        if not name:
            continue
        aliases = [a for a in names + _coerce_str_list(person.get("aliases")) if a.casefold() != name.casefold()]
        roles: List[Dict[str, Any]] = []
        for role in person.get("roles") or []:
            if not isinstance(role, dict):
                continue
            pct = role.get("percentage")
            roles.append({
                "type": clean_text(role.get("type", ""), 40),
                "company": clean_text(role.get("counterparty_company_label", ""), 200),
                "percentage": float(pct) if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None,
            })
        identifiers = _dedupe_identifiers(
            _coerce_identifiers(person.get("identifier_values")) + _coerce_identifiers(person.get("identifiers"))
        )
        persons.append({
            "kind": "person", "name": name, "aliases": dedupe_strings(aliases, 20),
            "identifiers": identifiers, "country": "", "roles": roles, "notes": [],
            "source_files": _coerce_str_list(person.get("source_files"), 10),
        })
    return {"companies": companies, "persons": persons}


def _role_key(role: Dict[str, Any]) -> Tuple[str, str, Any]:
    return (
        clean_text(role.get("type", ""), 40).casefold(),
        clean_text(role.get("company", ""), 200).casefold(),
        role.get("percentage"),
    )


def _merge_entity_records(
    base: Sequence[Dict[str, Any]], extra: Sequence[Dict[str, Any]], kind: str,
    max_items: int, id_prefix: str,
) -> Tuple[List[Dict[str, Any]], int]:
    merged: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    for origin_label, items in (("bundle", base), ("seed", extra)):
        for item in items:
            name = clean_text(item.get("name", ""), 300)
            if not name:
                continue
            key = " ".join(name_tokens(name, kind)) or fold_text(name)
            if not key:
                continue
            pos = index.get(key)
            if pos is None:
                pos = len(merged)
                index[key] = pos
                merged.append({
                    "kind": kind, "name": name, "aliases": [], "identifiers": [],
                    "country": clean_text(item.get("country", ""), 2).upper(),
                    "domains": [], "incorporation_date": "",
                    "roles": [], "sources": [], "notes": [], "source_files": [],
                })
            target = merged[pos]
            if origin_label not in target["sources"]:
                target["sources"].append(origin_label)
            known = {target["name"].casefold()} | {a.casefold() for a in target["aliases"]}
            for alias in [name] + list(item.get("aliases") or []):
                aclean = clean_text(alias, 300)
                if aclean and aclean.casefold() not in known:
                    target["aliases"].append(aclean)
                    known.add(aclean.casefold())
            target["aliases"] = target["aliases"][:20]
            target["identifiers"] = _dedupe_identifiers(list(target["identifiers"]) + list(item.get("identifiers") or []))
            if not target["country"] and item.get("country"):
                target["country"] = clean_text(item.get("country"), 2).upper()
            raw_domains = item.get("domains") or []
            if isinstance(raw_domains, str):
                raw_domains = [raw_domains]
            target["domains"] = dedupe_strings(
                list(target["domains"]) + [clean_text(d, 200) for d in raw_domains if d], 20
            )
            if not target["incorporation_date"] and item.get("incorporation_date"):
                target["incorporation_date"] = clean_text(item.get("incorporation_date"), 32)
            for role in item.get("roles") or []:
                if not isinstance(role, dict):
                    continue
                rkey = _role_key(role)
                if all(_role_key(r) != rkey for r in target["roles"]):
                    target["roles"].append(dict(role))
            for note in item.get("notes") or []:
                ntext = clean_text(note, 300)
                if ntext and ntext not in target["notes"]:
                    target["notes"].append(ntext)
            for sf in item.get("source_files") or []:
                stext = clean_text(sf, 200)
                if stext and stext not in target["source_files"]:
                    target["source_files"].append(stext)
    cap = max(1, int(max_items))
    truncated = max(0, len(merged) - cap)
    final: List[Dict[str, Any]] = []
    for i, rec in enumerate(merged[:cap], start=1):
        final.append({
            "entity_id": f"{id_prefix}{i:02d}",
            "kind": rec["kind"],
            "name": rec["name"],
            "aliases": list(rec["aliases"]),
            "identifiers": list(rec["identifiers"]),
            "country": rec["country"],
            "domains": list(rec["domains"])[:20],
            "incorporation_date": rec["incorporation_date"],
            "roles": list(rec["roles"]),
            "sources": list(rec["sources"]),
            "notes": list(rec["notes"])[:10],
            "source_files": list(rec["source_files"])[:10],
            "requires_human_review": True,
        })
    return final, truncated


def summarize_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    docs: List[Dict[str, str]] = []
    for doc in bundle.get("documents") or []:
        if isinstance(doc, dict):
            docs.append({
                "doc_id": clean_text(doc.get("doc_id", ""), 20),
                "source_file": clean_text(doc.get("source_file", ""), 200),
                "document_type": clean_text(doc.get("document_type", ""), 60),
            })
    codes: List[str] = []
    findings = bundle.get("findings")
    if isinstance(findings, list):
        for f in findings:
            code = clean_text(f.get("code", ""), 60) if isinstance(f, dict) else clean_text(f, 60)
            if code:
                codes.append(code)
    integrity = bundle.get("integrity") if isinstance(bundle.get("integrity"), dict) else {}
    src_pipe = integrity.get("manifest_pipeline")
    if not src_pipe:
        sp = bundle.get("source_preprocess")
        if isinstance(sp, dict):
            src_pipe = sp.get("pipeline")
    return {
        "analysis_version": clean_text(bundle.get("analysis_version", ""), 60),
        "source_pipeline": clean_text(src_pipe or "", 80),
        "documents_total": len(docs),
        "documents": docs[:200],
        "bundle_findings_total": len(codes),
        "bundle_finding_codes": dedupe_strings(codes, 80),
        "redacted_pii_output": bool(integrity.get("redacted_pii_output")),
    }


def _stage_raw_input(source: Path, stage_dir: Path, output_dir: Path) -> int:
    """Copia la documentacion a una carpeta temporal (evita que el pipeline escanee sus propias salidas)."""
    if source.is_file():
        shutil.copy2(source, stage_dir / source.name)
        return 1
    out_resolved = output_dir.resolve()
    skip_dirs = {".git", "__pycache__", "node_modules", ".pytest_cache"}
    staged = 0
    for path in sorted(source.rglob("*"), key=lambda p: p.as_posix().lower()):
        if not path.is_file():
            continue
        if path.suffix.lower() not in SUPPORTED_DOC_EXTENSIONS:
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        try:
            if path.resolve().is_relative_to(out_resolved):
                continue
        except (OSError, ValueError):
            pass
        rel = path.relative_to(source)
        dest = stage_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        staged += 1
    return staged


def _run_kyb_pipeline(staged_input: Path, pipeline_dir: Path, mode: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Ejecuta kyb_preprocess (si procede) y kyb_analysis; devuelve (bundle, pipeline_info)."""
    try:
        kyb_preprocess = importlib.import_module("kyb_preprocess")
        kyb_analysis = importlib.import_module("kyb_analysis")
    except Exception as exc:
        raise EddInputError(f"no se pudieron importar kyb_preprocess/kyb_analysis: {safe_error(exc)}")
    pre_dir = pipeline_dir / "preprocess"
    ana_dir = pipeline_dir / "analysis"
    info: Dict[str, Any] = {"mode": mode, "staged_input": mode == "raw_documents"}
    if mode == "raw_documents":
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = kyb_preprocess.main(["--input", str(staged_input), "--output", str(pre_dir)])
        except SystemExit as exc:
            raise EddInputError(f"kyb_preprocess termino con codigo {exc.code}")
        except Exception as exc:
            raise EddInputError(f"kyb_preprocess fallo: {safe_error(exc)}")
        manifest_path = pre_dir / "batch_manifest.json"
        if not manifest_path.is_file():
            raise EddInputError("kyb_preprocess no genero batch_manifest.json")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise EddInputError(f"batch_manifest.json invalido: {safe_error(exc)}")
        processed_ok = int(manifest.get("processed_ok") or 0)
        info["preprocess"] = {
            "files_total": manifest.get("files_total"),
            "processed_ok": processed_ok,
            "needs_ocr_count": manifest.get("needs_ocr_count"),
            "errors": manifest.get("errors"),
            "exit_code": rc,
        }
        if processed_ok <= 0:
            raise EddInputError(
                "kyb_preprocess no pudo procesar ningun documento (PDF escaneado/needs_ocr o formato ilegible); "
                "aporte una ficha legible o --entities"
            )
    elif mode == "preprocess_output":
        pre_dir = staged_input
        manifest_path = pre_dir / "batch_manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise EddInputError(f"batch_manifest.json invalido en la carpeta de preprocesado: {safe_error(exc)}")
        if manifest.get("redacted_pii"):
            raise EddInputError(
                "La salida de kyb_preprocess esta anonimizada (--redact-pii); no es apta para cribado OSINT. "
                "Reejecute kyb_preprocess sin --redact-pii."
            )
        if not isinstance(manifest.get("files"), list):
            raise EddInputError("batch_manifest.json sin lista 'files': no parece una salida valida de kyb_preprocess")
        processed_ok = int(manifest.get("processed_ok") or 0)
        if processed_ok <= 0:
            raise EddInputError("La salida de kyb_preprocess no contiene documentos procesados correctamente")
        info["preprocess"] = {
            "files_total": manifest.get("files_total"),
            "processed_ok": processed_ok,
            "needs_ocr_count": manifest.get("needs_ocr_count"),
            "errors": manifest.get("errors"),
            "staged_input": False,
        }
    try:
        analysis_result = kyb_analysis.analyze_preprocess_output(pre_dir, ana_dir, redact_pii=False)
    except Exception as exc:
        raise EddInputError(f"kyb_analysis fallo al analizar la documentacion: {safe_error(exc)}")
    bundle_path = ana_dir / "analysis_bundle.json"
    if not bundle_path.is_file():
        raise EddInputError("kyb_analysis no genero analysis_bundle.json")
    bundle = load_bundle_file(bundle_path)
    info["analysis_bundle"] = "pipeline/analysis/analysis_bundle.json"
    if isinstance(analysis_result, dict):
        info["analysis_version"] = clean_text(analysis_result.get("analysis_version", ""), 60)
    return bundle, info


def prepare_entities(
    input_path: Optional[Path], output_dir: Path, *, entities_file: Optional[str] = None,
    company_override: Optional[str] = None, max_companies: int = 25, max_persons: int = 50,
) -> Dict[str, Any]:
    """Resuelve entrada (analysis_bundle, ficha JSON standalone, --entities o --company)."""
    output_dir = Path(output_dir)
    if input_path is None and not entities_file and not company_override:
        raise EddInputError("debe indicar al menos --input, --entities o --company")
    seed: Dict[str, List[Dict[str, Any]]] = {"companies": [], "persons": []}
    warnings: List[str] = []
    if entities_file:
        seed = load_seed_entities(Path(entities_file))
    if company_override:
        override_record = _seed_company_record({"name": company_override})
        if override_record is None:
            raise EddInputError("--company no contiene un nombre de sociedad valido")
        seed["companies"].append(override_record)
    bundle: Optional[Dict[str, Any]] = None
    pipeline_info: Dict[str, Any] = {"mode": "standalone_seed" if input_path is None else "none", "staged_input": False}
    if input_path is not None:
        input_path = Path(input_path)
        if not input_path.exists():
            raise EddInputError(f"la entrada no existe: {input_path}")
    if input_path is not None and input_path.is_file():
        suffix = input_path.suffix.lower()
        if suffix == ".json":
            try:
                raw_json = json.loads(input_path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError) as exc:
                raise EddInputError(f"no se pudo leer archivo JSON ({input_path.name}): {safe_error(exc)}")
            if isinstance(raw_json, dict) and isinstance(raw_json.get("entities"), dict):
                bundle = load_bundle_file(input_path)
                pipeline_info = {"mode": "analysis_bundle_file", "staged_input": False, "analysis_bundle": input_path.name}
            elif _is_standalone_ficha_json(raw_json):
                if isinstance(raw_json, dict) and any(k in raw_json for k in ("name", "nombre", "razon_social")) and not any(k in raw_json for k in ("company", "companies", "persons", "directors", "shareholders", "entities")):
                    # Ficha plana de una unica entidad.
                    single_rec = _seed_company_record(raw_json) if fold_text(raw_json.get("kind", "company")) != "person" else _seed_person_record(raw_json)
                    if single_rec is not None:
                        target_key = "companies" if single_rec["kind"] == "company" else "persons"
                        seed[target_key].append(single_rec)
                else:
                    ficha_seed = load_seed_entities(input_path)
                    seed["companies"].extend(ficha_seed["companies"])
                    seed["persons"].extend(ficha_seed["persons"])
                pipeline_info = {"mode": "standalone_json", "staged_input": False, "input_file": input_path.name}
            else:
                bundle = load_bundle_file(input_path)
                pipeline_info = {"mode": "analysis_bundle_file", "staged_input": False, "analysis_bundle": input_path.name}
        elif suffix in SUPPORTED_DOC_EXTENSIONS:
            stage_dir = Path(tempfile.mkdtemp(prefix="kyb_edd_stage_"))
            try:
                if _stage_raw_input(input_path, stage_dir, output_dir) <= 0:
                    raise EddInputError(f"no se pudo preparar el documento de entrada: {input_path.name}")
                bundle, pipeline_info = _run_kyb_pipeline(stage_dir, output_dir / "pipeline", "raw_documents")
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)
        else:
            raise EddInputError(
                f"extension de entrada no soportada: {suffix or '(sin extension)'}; "
                "use un documento (.pdf/.docx/.xlsx/.csv/.txt/.md), carpeta de documentos, "
                "ficha JSON, salida de kyb_preprocess/kyb_analysis o analysis_bundle.json"
            )
    elif input_path is not None:
        bundle_path = input_path / "analysis_bundle.json"
        preprocess_manifest = input_path / "batch_manifest.json"
        if bundle_path.is_file() and ((input_path / "analysis_manifest.json").is_file() or not preprocess_manifest.is_file()):
            bundle = load_bundle_file(bundle_path)
            pipeline_info = {"mode": "analysis_output_dir", "staged_input": False, "analysis_bundle": "analysis_bundle.json"}
        elif preprocess_manifest.is_file():
            bundle, pipeline_info = _run_kyb_pipeline(input_path, output_dir / "pipeline", "preprocess_output")
        else:
            stage_dir = Path(tempfile.mkdtemp(prefix="kyb_edd_stage_"))
            try:
                staged = _stage_raw_input(input_path, stage_dir, output_dir)
                if staged <= 0:
                    raise EddInputError(
                        "no se encontraron documentos soportados en la carpeta de entrada "
                        f"({', '.join(sorted(SUPPORTED_DOC_EXTENSIONS))})"
                    )
                bundle, pipeline_info = _run_kyb_pipeline(stage_dir, output_dir / "pipeline", "raw_documents")
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)
    bundle_entities = extract_entities_from_bundle(bundle) if bundle is not None else {"companies": [], "persons": []}
    companies, trunc_c = _merge_entity_records(
        bundle_entities["companies"], seed["companies"], "company", max_companies, "C"
    )
    persons, trunc_p = _merge_entity_records(
        bundle_entities["persons"], seed["persons"], "person", max_persons, "P"
    )
    if trunc_c or trunc_p:
        warnings.append(
            f"Lista de entidades truncada: {trunc_c} sociedades y {trunc_p} personas omitidas por limites de configuracion"
        )
    if not companies and not persons:
        raise EddInputError(
            "No se identificaron sociedades ni personas a cribar en la documentacion. "
            "Aporte una ficha estructurada con --entities o indique una sociedad con --company."
        )
    bundle_info = summarize_bundle(bundle) if bundle is not None else None
    return {
        "companies": companies,
        "persons": persons,
        "all_entities": companies + persons,
        "bundle_info": bundle_info,
        "pipeline": pipeline_info,
        "warnings": warnings,
        "truncated": {"companies": trunc_c, "persons": trunc_p},
    }


# ---------------------------------------------------------------------------
# Puntuacion, hallazgos y evaluacion por entidad
# ---------------------------------------------------------------------------

OFFICIAL_WATCHLIST_SOURCES = ("ofac_sdn", "un_sc", "uk_ofsi", "eu_fsf")
NEWS_SEVERITY_POINTS: Dict[str, float] = {"critical": 45.0, "high": 28.0, "medium": 14.0, "low": 5.0}
NEWS_POINTS_CAP = 55.0
REGISTRY_PENALTIES: Dict[str, float] = {
    "LEI_NOT_FOUND": 12.0,
    "LEI_NAME_MISMATCH": 18.0,
    "LEI_NOT_ACTIVE": 10.0,
    "LEI_NAME_VARIATION": 3.0,
    "REGISTRY_ID_NOT_CORROBORATED": 4.0,
    "GLEIF_NO_MATCH": 0.0,
    "VAT_INVALID": 15.0,
    "VAT_NAME_MISMATCH": 6.0,
    "VAT_CHECK_UNAVAILABLE": 0.0,
    "REGISTRY_QUERY_LIMIT": 0.0,
    "VAT_VALID": 0.0,
    "SOURCE_UNAVAILABLE": 0.0,
}
REGISTRY_POINTS_CAP = 40.0
WATCHLIST_POINTS_CAP = 100.0


def risk_level_from_score(score: float) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "low"
    if value >= 70.0:
        return "critical"
    if value >= 40.0:
        return "high"
    if value >= 20.0:
        return "medium"
    return "low"


def match_primary_list_type(match: Dict[str, Any]) -> str:
    list_types = match.get("list_types")
    if isinstance(list_types, list):
        normalized = [normalize_list_type(lt) for lt in list_types if isinstance(lt, str)]
        if "sanctions" in normalized:
            return "sanctions"
        if "pep" in normalized:
            return "pep"
        if "debarment" in normalized:
            return "debarment"
        if "wanted" in normalized:
            return "wanted"
        if normalized:
            return normalized[0]
    return normalize_list_type(match.get("list_type", "watchlist"))


def watchlist_finding_code(list_type: str) -> str:
    if list_type == "sanctions":
        return "SANCTIONS_POTENTIAL_MATCH"
    if list_type == "pep":
        return "PEP_POTENTIAL_MATCH"
    return "WATCHLIST_POTENTIAL_MATCH"


def watchlist_match_factor(match: Dict[str, Any]) -> float:
    if match.get("identifier_match"):
        return 1.0
    mtype = clean_text(match.get("match_type", ""), 40)
    if mtype == "exact":
        return 1.0
    if mtype == "strong":
        return 0.85
    if mtype == "partial":
        return 0.65
    if mtype == "api_result":
        try:
            return max(0.5, min(1.0, float(match.get("match_score", 0.0)) / 100.0))
        except (TypeError, ValueError):
            return 0.7
    return 0.8


def watchlist_base_points(list_type: str) -> float:
    if list_type == "sanctions":
        return 90.0
    if list_type == "pep":
        return 55.0
    if list_type in ("debarment", "wanted"):
        return 45.0
    return 35.0


def watchlist_match_points(match: Dict[str, Any]) -> float:
    return round(watchlist_base_points(match_primary_list_type(match)) * watchlist_match_factor(match), 1)


def _compact_watchlist_match(match: Dict[str, Any], list_type: str) -> Dict[str, Any]:
    entry = match.get("entry") if isinstance(match.get("entry"), dict) else {}
    return {
        "source": clean_text(match.get("source", ""), 80),
        "list_type": list_type,
        "primary_name": clean_text(entry.get("primary_name", ""), 300),
        "matched_name": clean_text(match.get("matched_name") or entry.get("primary_name", ""), 300),
        "match_score": round(float(match.get("match_score", 0.0)), 1),
        "match_type": clean_text(match.get("match_type", ""), 40),
        "identifier_match": bool(match.get("identifier_match")),
        "matched_alias": bool(match.get("matched_alias")),
        "homonym_risk": clean_text(match.get("homonym_risk", ""), 20),
        "reference": clean_text(entry.get("reference", ""), 120),
        "url": safe_url(entry.get("url", ""), 500),
        "finding_code": watchlist_finding_code(list_type),
        "finding_points": watchlist_match_points(match),
        "requires_human_review": True,
    }


def build_watchlist_finding(
    entity: Dict[str, Any], match: Dict[str, Any], *, retrieved_at: str = "",
) -> Dict[str, Any]:
    entry = match.get("entry") if isinstance(match.get("entry"), dict) else {}
    list_type = match_primary_list_type(match)
    code = watchlist_finding_code(list_type)
    points = watchlist_match_points(match)
    severity = risk_level_from_score(points)
    source = clean_text(match.get("source", ""), 80) or "watchlist"
    entry_name = clean_text(entry.get("primary_name", ""), 300)
    mtype = clean_text(match.get("match_type", ""), 40)
    if match.get("identifier_match"):
        type_label = "coincidencia por identificador"
    elif mtype == "exact":
        type_label = "nombre exacto"
    elif mtype == "strong":
        type_label = "nombre muy similar"
    elif mtype == "partial":
        type_label = "nombre parcialmente similar"
    elif mtype == "api_result":
        type_label = "resultado API OpenSanctions"
    else:
        type_label = mtype or "coincidencia"
    type_label_es = {
        "sanctions": "sanciones", "pep": "persona expuesta políticamente (PEP)",
        "debarment": "exclusión/debarment", "wanted": "búsqueda/fugitivo",
        "regulatory": "watchlist regulatoria", "watchlist": "watchlist",
    }.get(list_type, list_type)
    summary = (
        f"Posible coincidencia en {type_label_es} ({source}): '{entry_name}' ~ '{entity['name']}' "
        f"[{type_label}, puntuación {round(float(match.get('match_score', 0.0)), 1)}, puntos {points}]"
    )
    details: Dict[str, Any] = {
        "source": source,
        "list_type": list_type,
        "matched_name": clean_text(match.get("matched_name") or entry_name, 300),
        "entry_primary_name": entry_name,
        "entry_aliases": list(entry.get("aliases") or [])[:10],
        "entry_countries": list(entry.get("countries") or [])[:10],
        "entry_dates_of_birth": list(entry.get("dates_of_birth") or [])[:6],
        "entry_identifiers": list(entry.get("identifiers") or [])[:8],
        "entry_programs": list(entry.get("programs") or [])[:8],
        "entry_remarks": clean_text(entry.get("remarks", ""), 400),
        "entry_reference": clean_text(entry.get("reference", ""), 120),
        "entry_url": safe_url(entry.get("url", ""), 500),
        "entry_entity_type": clean_text(entry.get("entity_type", ""), 20),
        "entity_aliases": list(entity.get("aliases") or [])[:10],
        "entity_identifiers": list(entity.get("identifiers") or [])[:8],
        "match_score": round(float(match.get("match_score", 0.0)), 1),
        "match_type": mtype,
        "identifier_match": bool(match.get("identifier_match")),
        "matched_alias": bool(match.get("matched_alias")),
        "homonym_risk": clean_text(match.get("homonym_risk", ""), 20),
        "points": points,
    }
    if isinstance(match.get("topics"), list) and match["topics"]:
        details["opensanctions_topics"] = list(match["topics"])[:10]
    if isinstance(match.get("datasets"), list) and match["datasets"]:
        details["opensanctions_datasets"] = list(match["datasets"])[:10]
    return make_raw_finding(
        code, severity, "watchlist_match", summary, details,
        entity=entity, source=source, url=entry.get("url", ""), retrieved_at=retrieved_at,
        requires_human_review=True,
        bucket=str(match.get("bucket") or ("hard_hit" if match.get("identifier_match") else "manual_review")),
        reason_codes=list(match.get("reason_codes") or (["EXACT_ID"] if match.get("identifier_match") else ["NAME_MATCH_NO_JURISDICTION"])),
    )


def watchlist_coverage(statuses: Sequence[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    """Fail-closed: exige que todas las listas oficiales habilitadas esten en estado 'ok'."""
    ok_sources: List[str] = []
    enabled_seen = 0
    failed_seen = False
    for st in statuses:
        if st.get("category") == "watchlist" and st.get("source") in OFFICIAL_WATCHLIST_SOURCES:
            status_val = str(st.get("status", ""))
            if status_val in ("disabled", "skipped"):
                continue
            enabled_seen += 1
            if status_val == "ok":
                ok_sources.append(str(st.get("source", "")))
            else:
                failed_seen = True
    return (enabled_seen > 0 and not failed_seen), dedupe_strings(ok_sources, 10)


def _fetch_display(retrieved_at: str) -> str:
    return clean_text(retrieved_at, 40) or ""


def run_screening(
    client: HttpClient, cfg: Dict[str, Any], prepared: Dict[str, Any], *,
    enabled_watchlists: bool = True, enabled_news: bool = True, enabled_registry: bool = True,
    since_days: Optional[int] = None, now_dt: Optional[datetime] = None,
    bundle_stage: Optional[str] = None,
) -> Dict[str, Any]:
    """Ejecuta todo el cribado OSINT/EDD y devuelve el cuerpo estructurado del informe."""
    now_dt = now_dt or datetime.now(timezone.utc)
    now_iso = iso_utc(now_dt)
    statuses: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    all_entities: List[Dict[str, Any]] = list(prepared.get("all_entities") or (prepared.get("companies", []) + prepared.get("persons", [])))
    companies: List[Dict[str, Any]] = list(prepared.get("companies") or [])
    since_days_eff = int(cfg.get("since_days", 365) if since_days is None else since_days)

    # 1) Listas oficiales y locales + indice de matching
    watch_entries, watch_findings, watch_summary = load_watchlists(
        client, cfg, statuses, enabled_flag=enabled_watchlists
    )
    findings.extend(watch_findings)
    index = WatchlistIndex()
    for entry in watch_entries:
        if isinstance(entry, dict):
            index.add(entry)
    # 1b) Adaptadores opcionales Phase 3: jurisdicciones, debarment y supervisores
    offline_mode = bool(getattr(client, "offline", False))
    jcfg = (cfg.get("sources") or {}).get("jurisdictions") or {}
    jurisdiction_records: List[Dict[str, Any]] = []
    for adapter, file_key, sha_key in (
        (FatfJurisdictionsAdapter(), "fatf_file", "fatf_sha256"),
        (EuHighRiskAmlAdapter(), "eu_aml_file", "eu_aml_sha256"),
        (EuTaxNonCooperativeAdapter(), "eu_tax_file", "eu_tax_sha256"),
    ):
        raw_fp = clean_text(jcfg.get(file_key, ""), 500)
        res = adapter.load(
            local_file=Path(raw_fp) if raw_fp else None,
            expected_sha256=clean_text(jcfg.get(sha_key, ""), 128),
        )
        statuses.append(res.status.to_dict())
        jurisdiction_records.extend(res.records)
        for rf in res.findings:
            findings.append(rf.to_dict())

    dcfg = (cfg.get("sources") or {}).get("debarment") or {}
    for adapter, file_key, sha_key in (
        (UsCslAdapter(), "us_csl_file", "us_csl_sha256"),
        (WorldBankDebarredAdapter(), "worldbank_file", "worldbank_sha256"),
        (EuEdesAdapter(), "eu_edes_file", "eu_edes_sha256"),
    ):
        raw_fp = clean_text(dcfg.get(file_key, ""), 500)
        if raw_fp or (adapter.name == "us_csl" and clean_text((cfg.get("api_keys") or {}).get("us_csl", ""), 200)):
            res = adapter.load(
                client=client if not raw_fp else None,
                offline=offline_mode,
                local_file=Path(raw_fp) if raw_fp else None,
                expected_sha256=clean_text(dcfg.get(sha_key, ""), 128),
                config=cfg,
            )
            statuses.append(res.status.to_dict())
            for entry in res.entries:
                index.add(entry)
                watch_entries.append(entry)
            for rf in res.findings:
                findings.append(rf.to_dict())

    scfg = (cfg.get("sources") or {}).get("supervisors") or {}
    for adapter, file_key, sha_key in (
        (CnmvWarningsAdapter(), "cnmv_file", "cnmv_sha256"),
        (FcaWarningsAdapter(), "fca_file", "fca_sha256"),
    ):
        raw_fp = clean_text(scfg.get(file_key, ""), 500)
        if raw_fp:
            res = adapter.load(
                local_file=Path(raw_fp),
                expected_sha256=clean_text(scfg.get(sha_key, ""), 128),
            )
            statuses.append(res.status.to_dict())
            for entry in res.entries:
                index.add(entry)
                watch_entries.append(entry)
            for rf in res.findings:
                findings.append(rf.to_dict())

    watch_summary["entries_total"] = len(watch_entries)

    # 2) Registro (GLEIF / VIES)
    registry_results, registry_findings, registry_summary = run_registry_checks(
        client, cfg, companies, statuses, enabled_flag=enabled_registry,
    )
    findings.extend(registry_findings)
    registry_summary["companies_with_gleif"] = sum(1 for r in registry_results.values() if r["gleif"].get("best_match"))

    # 2b) Huella digital OSINT (solo si --enable-footprint / config)
    footprint_enabled = bool(((cfg.get("sources") or {}).get("footprint") or {}).get("enabled", False))
    footprint_by_entity: Dict[str, List[Dict[str, Any]]] = {}
    if footprint_enabled:
        footprint_by_entity, fp_findings, fp_statuses = run_footprint_checks(
            client, companies, enabled=True, now_dt=now_dt,
        )
        for st_obj in fp_statuses:
            statuses.append(st_obj.to_dict())
        for rf in fp_findings:
            findings.append(rf.to_dict())

    # 3) Noticias
    news_by_entity, news_summary = screen_news(
        client, cfg, all_entities, statuses, findings, enabled_flag=enabled_news,
        since_days=since_days_eff, now_dt=now_dt,
    )

    # 4) OpenSanctions (opcional)
    os_matches = run_opensanctions(client, cfg, all_entities, statuses, enabled_flag=enabled_watchlists)

    # 5) Cobertura
    watch_ok, official_ok_sources = watchlist_coverage(statuses)
    news_ok = bool(news_summary.get("coverage_ok"))
    news_sources_ok = list(news_summary.get("coverage_sources") or [])
    screening_complete = bool(watch_ok and news_ok)
    degraded_sources = [
        str(st.get("source", ""))
        for st in statuses
        if st.get("status") in ("degraded", "incomplete", "unavailable", "partial")
    ]
    coverage = {
        "screening_complete": bool(screening_complete and not degraded_sources),
        "watchlist_coverage_ok": watch_ok,
        "official_watchlist_sources_ok": official_ok_sources,
        "news_coverage_ok": news_ok,
        "news_sources_ok": news_sources_ok,
        "note": (
            "Cobertura completa (fail-closed): todas las listas oficiales de sanciones habilitadas respondieron 'ok', "
            "la cobertura de noticias es suficiente y no hay fuentes degradadas/parciales."
            if (screening_complete and not degraded_sources) else
            "Cobertura incompleta: la ausencia de resultados no permite descartar riesgo; se requiere revision humana y ampliar fuentes."
        ),
    }
    status_retrieved: Dict[str, str] = {}
    for st in statuses:
        if st.get("status") in ("ok", "partial") and st.get("retrieved_at"):
            status_retrieved.setdefault(str(st.get("source", "")), str(st["retrieved_at"]))

    # 6) Evaluacion por entidad
    watch_min_score = float(cfg.get("watchlist_min_score", 80.0))
    max_matches = int(cfg.get("watchlist_max_matches_per_entity", 10))
    entities_out: List[Dict[str, Any]] = []
    for entity in all_entities:
        eid = entity["entity_id"]
        names = [entity["name"]] + list(entity.get("aliases") or [])
        ent_countries = [entity["country"]] if entity.get("country") else []
        index_matches = index.search(
            entity["kind"], names, entity.get("identifiers") or [],
            min_score=watch_min_score, max_matches=max_matches, countries=ent_countries,
        )
        if jurisdiction_records and ent_countries:
            for jhit in match_entity_jurisdictions(ent_countries, jurisdiction_records):
                findings.append(make_raw_finding(
                    "JURISDICTION_HIGH_RISK",
                    "high" if jhit.get("list_tier") in ("black", "high_risk", "annex_i") else "medium",
                    "jurisdiction_risk",
                    f"Jurisdiccion de riesgo ({jhit['source']} / {jhit['list_tier']}): {jhit.get('name') or jhit.get('code')}",
                    jhit,
                    entity=entity, source=jhit["source"], retrieved_at=now_iso,
                    bucket="manual_review", reason_codes=["JURISDICTION_HIGH_RISK"],
                ))
        os_list = list(os_matches.get(eid) or [])
        all_matches: List[Dict[str, Any]] = list(index_matches) + os_list
        all_matches.sort(key=lambda m: (-watchlist_match_points(m), -float(m.get("match_score", 0.0)), m.get("source", ""), m.get("entry", {}).get("primary_name", "")))
        watchlist_finding_objs: List[Dict[str, Any]] = []
        compact_matches: List[Dict[str, Any]] = []
        best_watch: Dict[Tuple[str, str], float] = {}
        for match in all_matches:
            lt = match_primary_list_type(match)
            code = watchlist_finding_code(lt)
            pts = watchlist_match_points(match)
            entry = match.get("entry") if isinstance(match.get("entry"), dict) else {}
            src_name = clean_text(match.get("source", ""), 80)
            finding = build_watchlist_finding(
                entity, match, retrieved_at=status_retrieved.get(src_name, "") or _fetch_display(""),
            )
            watchlist_finding_objs.append(finding)
            compact = _compact_watchlist_match(match, lt)
            compact["finding_code"] = code
            compact_matches.append(compact)
            key = (code, fold_text(entry.get("primary_name", "")))
            if pts > best_watch.get(key, -1.0):
                best_watch[key] = pts
        findings.extend(watchlist_finding_objs)
        watchlist_points = round(min(WATCHLIST_POINTS_CAP, sum(best_watch.values())), 1)

        # Noticias
        news_entry = news_by_entity.get(eid) or {
            "items": [], "raw_hits": 0, "unique_hits": 0, "returned_hits": 0,
            "dropped_old": 0, "dropped_duplicate": 0, "dropped_over_limit": 0, "queries": [],
        }
        news_items = list(news_entry.get("items") or [])
        news_sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        news_cat_counts: Dict[str, int] = {}
        for item in news_items:
            sev = item.get("severity", "low")
            news_sev_counts[sev] = news_sev_counts.get(sev, 0) + 1
            cat = item.get("category", "unclassified")
            news_cat_counts[cat] = news_cat_counts.get(cat, 0) + 1
        news_points = round(min(NEWS_POINTS_CAP, sum(NEWS_SEVERITY_POINTS.get(it.get("severity", "low"), 5.0) for it in news_items)), 1)
        if news_items:
            top = news_items[0]
            summary = (
                f"{len(news_items)} resultado(s) de medios adversos para {entity['name']}: "
                f"{news_sev_counts['critical']} críticos, {news_sev_counts['high']} altos, "
                f"{news_sev_counts['medium']} medios, {news_sev_counts['low']} bajos; "
                f"categoría principal: {CATEGORY_LABELS.get(top.get('category'), top.get('category'))}"
            )
            details = {
                "source": "adverse_media",
                "entity_name": entity["name"],
                "items_count": len(news_items),
                "severity_counts": dict(news_sev_counts),
                "category_counts": dict(news_cat_counts),
                "points": news_points,
                "top_items": [
                    {
                        "news_id": it.get("news_id"), "title": it.get("title"), "url": it.get("url"),
                        "sources": it.get("sources"), "published_date": it.get("published_date"),
                        "category": it.get("category"), "severity": it.get("severity"),
                        "excerpt": it.get("excerpt"), "risk_keywords": it.get("risk_keywords"),
                        "requires_human_review": True,
                    }
                    for it in news_items[:10]
                ],
                "note": "Resultados de consultas con terminos negativos; las coincidencias de nombre y la atribucion deben verificarse manualmente.",
            }
            findings.append(make_raw_finding(
                "ADVERSE_MEDIA_HITS", top.get("severity", "low"), "adverse_media", summary, details,
                entity=entity, source="adverse_media", url=top.get("url", ""), retrieved_at=now_iso,
                requires_human_review=True,
            ))

        # Registro: penalizaciones a partir de hallazgos ya emitidos para la entidad
        registry_points = 0.0
        for f in findings:
            if f.get("entity_id") == eid and f.get("code") in REGISTRY_PENALTIES:
                registry_points += REGISTRY_PENALTIES[f["code"]]
        registry_points = round(min(REGISTRY_POINTS_CAP, registry_points), 1)

        raw_total = round(watchlist_points + news_points + registry_points, 1)
        total = round(min(100.0, raw_total), 1)
        level = risk_level_from_score(total)
        reg_entry = registry_results.get(eid) or {
            "entity_id": eid, "entity_name": entity["name"],
            "gleif": {"status": "skipped", "queries": [], "best_match": None},
            "vies": {"status": "skipped", "checks": []},
        }
        entity_out: Dict[str, Any] = {
            "entity_id": eid,
            "kind": entity["kind"],
            "name": entity["name"],
            "aliases": list(entity.get("aliases") or []),
            "identifiers": list(entity.get("identifiers") or []),
            "country": entity.get("country", ""),
            "roles": list(entity.get("roles") or []),
            "sources": list(entity.get("sources") or []),
            "source_files": list(entity.get("source_files") or []),
            "notes": list(entity.get("notes") or []),
            "risk_score": total,
            "risk_level": level,
            "risk_level_label": RISK_LEVEL_LABELS.get(level, level),
            "score_breakdown": {
                "watchlist": watchlist_points,
                "adverse_media": news_points,
                "registry": registry_points,
                "raw_total": raw_total,
                "capped_total": total,
            },
            "screening_complete": screening_complete,
            "coverage": {"watchlist_ok": watch_ok, "news_ok": news_ok},
            "watchlist_matches": compact_matches,
            "adverse_media": {
                "points": news_points,
                "raw_hits": news_entry.get("raw_hits", 0),
                "unique_hits": news_entry.get("unique_hits", 0),
                "returned_hits": news_entry.get("returned_hits", len(news_items)),
                "dropped_old": news_entry.get("dropped_old", 0),
                "dropped_duplicate": news_entry.get("dropped_duplicate", 0),
                "dropped_over_limit": news_entry.get("dropped_over_limit", 0),
                "severity_counts": dict(news_sev_counts),
                "category_counts": dict(news_cat_counts),
                "items": news_items,
            },
            "registry": reg_entry,
            "footprint": list(footprint_by_entity.get(eid) or []),
            "finding_ids": [],
            "finding_codes": [],
            "finding_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "requires_human_review": True,
        }
        entities_out.append(entity_out)

    # 7) Hallazgos globales de cobertura / truncado
    trunc = prepared.get("truncated") or {}
    trunc_c = int(trunc.get("companies") or 0)
    trunc_p = int(trunc.get("persons") or 0)
    if trunc_c or trunc_p:
        findings.append(make_raw_finding(
            "ENTITY_LIST_TRUNCATED", "medium", "coverage_gap",
            f"Lista de entidades truncada por limites de configuracion: {trunc_c} sociedades y {trunc_p} personas omitidas",
            {"companies_omitted": trunc_c, "persons_omitted": trunc_p},
            source="kyb_edd", requires_human_review=True,
        ))
    if not screening_complete:
        missing: List[str] = []
        if not watch_ok:
            missing.append("ninguna fuente oficial de sanciones/watchlist respondio correctamente")
        if not news_ok:
            missing.append("ninguna fuente de noticias respondio correctamente")
        findings.append(make_raw_finding(
            "SCREENING_INCOMPLETE", "medium", "coverage_gap",
            "Cribado OSINT incompleto: " + "; ".join(missing) + ". La ausencia de resultados no descarta riesgo.",
            {
                "watchlist_coverage_ok": watch_ok, "official_watchlist_sources_ok": official_ok_sources,
                "news_coverage_ok": news_ok, "news_sources_ok": news_sources_ok,
            },
            source="kyb_edd", requires_human_review=True,
        ))

    # 8) Finalizacion determinista de hallazgos (IDs F001..)
    indexed = list(enumerate(findings))
    indexed.sort(key=lambda pair: (
        SEVERITY_ORDER.get(pair[1].get("severity", "info"), 9),
        pair[1].get("entity_id") or "ZZZ",
        pair[1].get("code", ""),
        pair[0],
    ))
    final_findings: List[Dict[str, Any]] = []
    for i, (_idx, finding) in enumerate(indexed, start=1):
        finding["finding_id"] = f"F{i:03d}"
        final_findings.append(finding)
    findings_by_entity: Dict[str, List[Dict[str, Any]]] = {}
    for finding in final_findings:
        eid = finding.get("entity_id")
        if eid:
            findings_by_entity.setdefault(str(eid), []).append(finding)
    for entity_out in entities_out:
        ef = findings_by_entity.get(entity_out["entity_id"], [])
        entity_out["finding_ids"] = [f["finding_id"] for f in ef]
        entity_out["finding_codes"] = dedupe_preserve(f["code"] for f in ef)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in ef:
            sev = f.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1
        entity_out["finding_counts"] = counts

    # 9) Resumen global
    entity_scores = [float(e["risk_score"]) for e in entities_out]
    overall_score = round(max(entity_scores), 1) if entity_scores else 0.0
    overall_level = risk_level_from_score(overall_score)
    if not screening_complete and overall_score < 40.0:
        overall_level = "undetermined"
    entities_by_level = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for entity_out in entities_out:
        entities_by_level[entity_out["risk_level"]] = entities_by_level.get(entity_out["risk_level"], 0) + 1
    findings_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    finding_codes: List[str] = []
    for f in final_findings:
        sev = f.get("severity", "info")
        findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1
        finding_codes.append(f.get("code", ""))
    top_entities = sorted(entities_out, key=lambda e: (-float(e["risk_score"]), e["entity_id"]))[:5]
    hard_hits_count = sum(1 for f in final_findings if f.get("bucket") == "hard_hit")
    manual_review_count = sum(1 for f in final_findings if f.get("bucket") == "manual_review")
    discarded_count = sum(1 for f in final_findings if f.get("bucket") == "discarded")
    alert_count = sum(
        1 for f in final_findings
        if f.get("classification") in ("watchlist_match", "adverse_media", "jurisdiction_risk", "footprint")
        or (
            f.get("classification") in ("registry", "identity_discrepancy", "registry_check")
            and f.get("severity") in ("critical", "high", "medium")
        )
    )
    overall = {
        "risk_score": overall_score,
        "risk_level": overall_level,
        "risk_level_label": RISK_LEVEL_LABELS.get(overall_level, overall_level),
        "screening_complete": screening_complete and not degraded_sources,
        "watchlist_coverage_ok": watch_ok,
        "official_watchlist_sources_ok": official_ok_sources,
        "news_coverage_ok": news_ok,
        "news_sources_ok": news_sources_ok,
        "degraded_sources": dedupe_strings(degraded_sources, 40),
        "alert_count": alert_count,
        "hard_hits_count": hard_hits_count,
        "manual_review_count": manual_review_count,
        "discarded_count": discarded_count,
        "entities_total": len(entities_out),
        "entities_by_risk_level": entities_by_level,
        "findings_total": len(final_findings),
        "findings_by_severity": findings_by_severity,
        "finding_codes": dedupe_strings([c for c in finding_codes if c], 80),
        "top_entities": [
            {"entity_id": e["entity_id"], "name": e["name"], "kind": e["kind"], "risk_score": e["risk_score"], "risk_level": e["risk_level"]}
            for e in top_entities
        ],
        "requires_human_review": True,
        "determination_note": (
            "Nivel global indeterminado por cobertura incompleta y puntuacion inferior a 40: no debe interpretarse como riesgo bajo."
            if overall_level == "undetermined" else
            "Evaluacion de indicios para revision humana; no es una decision automatizada ni asesoramiento legal."
        ),
    }
    os_total = sum(len(v) for v in os_matches.values())
    return {
        "generated_at": now_iso,
        "overall": overall,
        "coverage": coverage,
        "entities": entities_out,
        "findings": final_findings,
        "sources": statuses,
        "summary": {
            "watchlist": watch_summary,
            "news": news_summary,
            "registry": registry_summary,
            "opensanctions": {"matches_total": os_total},
            "score_weights": {
                "watchlist_base": {"sanctions": 90, "pep": 55, "other_high": 45, "watchlist": 35},
                "watchlist_match_factor": {"identifier_or_exact": 1.0, "strong": 0.85, "partial": 0.65, "api": "score/100 (min 0.5)"},
                "watchlist_cap": WATCHLIST_POINTS_CAP,
                "adverse_media_severity": dict(NEWS_SEVERITY_POINTS),
                "adverse_media_cap": NEWS_POINTS_CAP,
                "registry_penalties": dict(REGISTRY_PENALTIES),
                "registry_cap": REGISTRY_POINTS_CAP,
                "entity_levels": {"critical": ">=70", "high": ">=40", "medium": ">=20", "low": "<20"},
                "overall_undetermined": "cobertura incompleta y puntuacion global < 40",
            },
            "since_days": since_days_eff,
        },
    }


# ---------------------------------------------------------------------------
# Configuracion, informe (JSON/Markdown/CSV), manifiesto y CLI
# ---------------------------------------------------------------------------

def _deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = {k: copy_value(v) for k, v in base.items()}
        for k, v in override.items():
            if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
                merged[k] = _deep_merge(merged[k], v)
            else:
                merged[k] = copy_value(v)
        return merged
    return copy_value(override)


def copy_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: copy_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [copy_value(v) for v in value]
    return value


def _apply_env_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    keys = cfg.setdefault("api_keys", {})
    if not isinstance(keys, dict):
        keys = {}
        cfg["api_keys"] = keys
    for env_name in ("KYB_EDD_OPENSANCTIONS_KEY", "OPENSANCTIONS_API_KEY"):
        val = clean_text(os.environ.get(env_name, ""), 200)
        if val:
            keys["opensanctions"] = val
            break
    for env_name in ("KYB_EDD_NEWSAPI_KEY", "NEWSAPI_KEY"):
        val = clean_text(os.environ.get(env_name, ""), 200)
        if val:
            keys["newsapi"] = val
            break
    for env_name in ("KYB_EDD_US_CSL_KEY", "CSL_API_KEY"):
        val = clean_text(os.environ.get(env_name, ""), 200)
        if val:
            keys["us_csl"] = val
            break
    if not clean_text(cfg.get("contact", ""), 160):
        cfg["contact"] = clean_text(os.environ.get("KYB_EDD_CONTACT", ""), 160)
    return cfg


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """Carga configuracion JSON y la fusiona con DEFAULT_CONFIG + variables de entorno."""
    cfg = copy_value(DEFAULT_CONFIG)
    if path:
        p = Path(path)
        if not p.is_file():
            raise EddInputError(f"el archivo --config no existe: {path}")
        try:
            data = json.loads(p.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise EddInputError(f"JSON de --config invalido: {safe_error(exc)}")
        if not isinstance(data, dict):
            raise EddInputError("el JSON de --config debe ser un objeto")
        endpoints_override = data.get("endpoints")
        if endpoints_override is not None:
            if not isinstance(endpoints_override, dict):
                raise EddInputError("config.endpoints debe ser un objeto {nombre: url}")
            for name, url in endpoints_override.items():
                if not isinstance(url, str) or not is_http_url(url):
                    raise EddInputError(f"endpoint invalido en config para '{name}': solo se admiten URLs http/https")
        cfg = _deep_merge(cfg, data)
        # Asegura que los endpoints por defecto siguen presentes si solo se sobrescribe alguno.
        merged_endpoints = dict(DEFAULT_ENDPOINTS)
        merged_endpoints.update({k: v for k, v in cfg.get("endpoints", {}).items() if isinstance(v, str)})
        cfg["endpoints"] = merged_endpoints
        for section in ("sources", "news", "registry", "api_keys"):
            if not isinstance(cfg.get(section), dict):
                raise EddInputError(f"config.{section} debe ser un objeto")
        if not isinstance(cfg.get("sources", {}).get("watchlists"), dict) or not isinstance(cfg.get("sources", {}).get("news"), dict) or not isinstance(cfg.get("sources", {}).get("registry"), dict):
            raise EddInputError("config.sources debe contener los objetos watchlists, news y registry")
    return _apply_env_config(cfg)


def build_report(
    prepared: Dict[str, Any], screening: Dict[str, Any], cfg: Dict[str, Any], *,
    input_path: str, output_dir: str, cache_dir: str, flags: Dict[str, Any],
) -> Dict[str, Any]:
    ncfg = cfg.get("sources", {}).get("news", {}) or {}
    runtime_sources = {str(s.get("source")): str(s.get("status")) for s in screening.get("sources", [])}
    return {
        "report_version": EDD_VERSION,
        "generated_at": screening.get("generated_at"),
        "legal_notice": LEGAL_NOTICE,
        "input": {
            "path": str(input_path),
            "mode": prepared.get("pipeline", {}).get("mode"),
            "pipeline": sanitize_json_value(prepared.get("pipeline", {})),
            "bundle": sanitize_json_value(prepared.get("bundle_info")),
        },
        "options": {
            "offline": bool(flags.get("offline")),
            "refresh": bool(flags.get("refresh")),
            "watchlists_enabled": not bool(flags.get("no_watchlists")),
            "news_enabled": not bool(flags.get("no_news")),
            "registry_enabled": not bool(flags.get("no_registry")),
            "public_rss_enabled": bool(ncfg.get("google_news_rss") or ncfg.get("bing_news_rss")),
            "since_days": int(flags.get("since_days") if flags.get("since_days") is not None else cfg.get("since_days", 365)),
            "contact_configured": bool(clean_text(cfg.get("contact", ""), 160)),
            "opensanctions_key_configured": bool(clean_text((cfg.get("api_keys") or {}).get("opensanctions", ""), 200)),
            "newsapi_key_configured": bool(clean_text((cfg.get("api_keys") or {}).get("newsapi", ""), 200)),
            "local_watchlist_files": len(cfg.get("sources", {}).get("watchlists", {}).get("local_files") or []),
            "custom_feeds": len(((cfg.get("news") or {}).get("custom_feeds") or [])),
            "max_companies": int(cfg.get("max_companies", 25)),
            "max_persons": int(cfg.get("max_persons", 50)),
        },
        "overall": screening.get("overall"),
        "coverage": screening.get("coverage"),
        "warnings": list(prepared.get("warnings") or []),
        "entities": screening.get("entities", []),
        "findings": screening.get("findings", []),
        "sources": screening.get("sources", []),
        "summary": screening.get("summary", {}),
        "methodology": {
            "purpose": (
                "Cribado OSINT y debida diligencia reforzada (EDD) sobre la sociedad analizada, sus accionistas, "
                "administradores y entidades relacionadas, usando exclusivamente fuentes publicas y abiertas."
            ),
            "entity_extraction": (
                "Entidades extraidas automaticamente del analysis_bundle.json de kyb_analysis (sociedades, personas, "
                "identificadores y relaciones de titularidad) y, opcionalmente, de la ficha estructurada --entities/--company."
            ),
            "name_matching": (
                "Normalizacion (minusculas, sin acentos, sin sufijos societarios ni stopwords); similitud exacta, "
                "fuerte (incluye iniciales) o parcial con umbrales configurables (por defecto 80/100). "
                "Las coincidencias por nombre de personas conllevan alto riesgo de homonimia y requieren verificacion documental."
            ),
            "adverse_media": (
                "Consultas con el nombre entrecomillado y terminos negativos ES/EN; los resultados se clasifican localmente "
                "por palabras clave (con limites de palabra y sin acentos), se deduplican por URL canonica y se filtran por fecha. "
                "Los resultados sin palabra clave local se conservan como 'unclassified' de baja severidad para revision manual. "
                "No se descargan cuerpos de articulos ni se eluden paywalls, muros de registro o controles de acceso."
            ),
            "scoring": (
                "Puntuacion por entidad = min(100, puntos watchlist + puntos medios adversos + puntos registro). "
                "Niveles: critico >=70, alto >=40, medio >=20, bajo <20. Nivel global = maximo por entidad; "
                "si la cobertura es incompleta y la puntuacion global <40, el nivel global es 'indeterminado'."
            ),
            "human_review": (
                "Todos los hallazgos son potenciales y requieren revision humana documentada. "
                "La herramienta no toma decisiones automatizadas sobre personas (RGPD art. 22) ni sustituye el juicio del analista."
            ),
            "limitations": [
                "La ausencia de resultados no equivale a ausencia de riesgo (especialmente con cobertura incompleta o listas no disponibles).",
                "Los registros oficiales pueden estar desactualizados o no cubrir todas las jurisdicciones; GLEIF depende de LEI disponibles y VIES de identificadores fiscales UE.",
                "Las coincidencias por nombre pueden ser homonimos; no se confirma identidad sin verificacion documental adicional.",
                "Los medios pueden contener errores, sesgos o informacion desactualizada; los extractos son solo indicios.",
                "Las fuentes de noticias y listas pueden cambiar sus condiciones de uso; revise la configuracion y los terminos vigentes antes de usar cada fuente.",
                "La cache local contiene terminos de busqueda y resultados (posible PII): aplique minimizacion, control de acceso y plazos de retencion.",
            ],
            "data_protection": (
                "Datos tratados bajo interes legitimo y minimizacion; la cache HTTP local (por defecto <output>/cache) "
                "guarda terminos de busqueda y respuestas (posible PII) y debe protegerse y purgarse segun la politica de retencion."
            ),
        },
        "paths": {
            "output_dir": str(output_dir),
            "cache_dir": str(cache_dir),
            "runtime_source_status": runtime_sources,
        },
    }


def _md_code(text: Any, max_chars: int = 500) -> str:
    body = clean_text(text, max_chars).replace("`", "'")
    return f"`{body}`"


def _md_detail_value(value: Any) -> str:
    if isinstance(value, bool):
        return "sí" if value else "no"
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        if all(isinstance(x, (str, int, float, bool)) for x in value):
            return md_escape("; ".join(str(x) for x in value))
        return _md_code(json.dumps(sanitize_json_value(value), ensure_ascii=False), 500)
    if isinstance(value, dict):
        return _md_code(json.dumps(sanitize_json_value(value), ensure_ascii=False), 500)
    if isinstance(value, float):
        return clean_text(round(value, 2), 40)
    return md_escape(value)


FINDING_DETAIL_ORDER: List[Tuple[str, str]] = [
    ("source", "Fuente"),
    ("list_type", "Tipo de lista"),
    ("matched_name", "Nombre coincidente"),
    ("entry_primary_name", "Entrada en la lista"),
    ("entry_aliases", "Alias de la entrada"),
    ("entry_countries", "Países"),
    ("entry_dates_of_birth", "Fechas de nacimiento"),
    ("entry_identifiers", "Identificadores de la entrada"),
    ("entry_programs", "Programas"),
    ("entry_reference", "Referencia"),
    ("entry_remarks", "Observaciones de la entrada"),
    ("match_score", "Puntuación de coincidencia"),
    ("match_type", "Tipo de coincidencia"),
    ("identifier_match", "Coincidencia por identificador"),
    ("homonym_risk", "Riesgo de homonimia"),
    ("entity_identifiers", "Identificadores de la entidad"),
    ("points", "Puntos"),
    ("lei", "LEI"),
    ("gleif_name", "Nombre en GLEIF"),
    ("name_similarity", "Similitud de nombre"),
    ("entity_status", "Estado de la entidad en GLEIF"),
    ("registration_status", "Estado del registro en GLEIF"),
    ("country", "País"),
    ("vat", "NIF/VAT"),
    ("vies_name", "Nombre en VIES"),
    ("user_error", "Error VIES"),
    ("items_count", "Nº de resultados"),
    ("severity_counts", "Conteo por severidad"),
    ("category_counts", "Conteo por categoría"),
    ("watchlist_coverage_ok", "Cobertura watchlists"),
    ("news_coverage_ok", "Cobertura noticias"),
    ("official_watchlist_sources_ok", "Fuentes oficiales operativas"),
    ("news_sources_ok", "Fuentes de noticias operativas"),
    ("companies_omitted", "Sociedades omitidas"),
    ("persons_omitted", "Personas omitidas"),
    ("ok_queries", "Consultas correctas"),
    ("errors", "Errores"),
]


def _render_finding_details_md(finding: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    details = finding.get("details") if isinstance(finding.get("details"), dict) else {}
    for key, label in FINDING_DETAIL_ORDER:
        if key not in details:
            continue
        value = details.get(key)
        if value in (None, "", [], {}):
            continue
        if key == "official_watchlist_sources_ok" or key == "news_sources_ok":
            if not value:
                continue
        out.append(f"- **{md_escape(label)}:** {_md_detail_value(value)}")
    top_items = details.get("top_items")
    if isinstance(top_items, list) and top_items:
        out.append("- **Resultados destacados:**")
        for item in top_items[:10]:
            if not isinstance(item, dict):
                continue
            date_txt = clean_text(item.get("published_date", ""), 20) or "fecha desconocida"
            sev = clean_text(item.get("severity", "low"), 20)
            cat = CATEGORY_LABELS.get(item.get("category", ""), clean_text(item.get("category", ""), 60))
            out.append(
                f"  - {md_link(item.get('url', ''), item.get('title', '') or '(sin titulo)')} "
                f"— {md_escape(date_txt)} — {md_escape(SEVERITY_LABELS.get(sev, sev))} / {md_escape(cat)}"
            )
            excerpt = clean_text(item.get("excerpt", ""), 260)
            if excerpt:
                out.append(f"    - Extracto: {md_escape(excerpt)}")
    if finding.get("url"):
        out.append(f"- **Enlace:** {md_link(finding.get('url'), finding.get('url'))}")
    out.append(f"- **Revisión humana requerida:** {'sí' if finding.get('requires_human_review', True) else 'no'}")
    return out


def render_markdown(report: Dict[str, Any]) -> str:
    overall = report.get("overall") or {}
    coverage = report.get("coverage") or {}
    lines: List[str] = []
    add = lines.append
    add("# Informe OSINT / Enhanced Due Diligence (EDD)")
    add("")
    add(f"- **Generado:** {md_escape(report.get('generated_at', ''))}")
    add(f"- **Version de la herramienta:** {md_escape(report.get('report_version', EDD_VERSION))}")
    inp = report.get("input") or {}
    add(f"- **Entrada analizada:** {md_escape(inp.get('path', ''))} (modo: {md_escape(inp.get('mode', 'n/d'))})")
    add(f"- **Nivel global:** **{md_escape(str(overall.get('risk_level_label', 'n/d')).upper())}** "
        f"(puntuacion {md_escape(overall.get('risk_score', 0))}/100) — cobertura "
        f"{'completa' if overall.get('screening_complete') else 'INCOMPLETA'}")
    add("")
    add("> " + md_escape(report.get("legal_notice", LEGAL_NOTICE)))
    add("")

    # Resumen ejecutivo
    add("## 1. Resumen ejecutivo")
    add("")
    if not overall.get("screening_complete"):
        add("> **Atencion:** el cribado tiene cobertura incompleta. La ausencia de resultados no permite descartar riesgo. "
            + md_escape(overall.get("determination_note", "")))
        add("")
    else:
        add(md_escape(overall.get("determination_note", "")))
        add("")
    add(f"- **Puntuacion global:** {md_escape(overall.get('risk_score', 0))}/100")
    add(f"- **Nivel de riesgo global:** {md_escape(overall.get('risk_level_label', 'n/d'))}")
    add(f"- **Cribado completo:** {'sí' if overall.get('screening_complete') else 'no'}")
    counts = overall.get("entities_by_risk_level") or {}
    add(f"- **Entidades cribadas:** {overall.get('entities_total', 0)} "
        f"(crítico: {counts.get('critical', 0)}, alto: {counts.get('high', 0)}, "
        f"medio: {counts.get('medium', 0)}, bajo: {counts.get('low', 0)})")
    fsev = overall.get("findings_by_severity") or {}
    add(f"- **Hallazgos:** {overall.get('findings_total', 0)} "
        f"(crítico: {fsev.get('critical', 0)}, alto: {fsev.get('high', 0)}, medio: {fsev.get('medium', 0)}, "
        f"bajo: {fsev.get('low', 0)}, informativo: {fsev.get('info', 0)})")
    if overall.get("official_watchlist_sources_ok"):
        add(f"- **Fuentes oficiales de sanciones operativas:** {md_escape(', '.join(overall.get('official_watchlist_sources_ok') or []))}")
    else:
        add("- **Fuentes oficiales de sanciones operativas:** ninguna")
    if overall.get("news_sources_ok"):
        add(f"- **Fuentes de noticias operativas:** {md_escape(', '.join(overall.get('news_sources_ok') or []))}")
    else:
        add("- **Fuentes de noticias operativas:** ninguna")
    if overall.get("finding_codes"):
        add(f"- **Codigos de hallazgo:** {md_escape(', '.join(overall.get('finding_codes') or []))}")
    add("")
    top_entities = overall.get("top_entities") or []
    if top_entities:
        add("### Entidades con mayor puntuacion")
        add("")
        add("| Entidad | Tipo | Nombre | Puntuacion | Nivel |")
        add("|---|---|---|---:|---|")
        for ent in top_entities:
            add(f"| {md_cell(ent.get('entity_id'))} | {md_cell(ent.get('kind'))} | {md_cell(ent.get('name'))} | "
                f"{md_cell(ent.get('risk_score'))} | {md_cell(RISK_LEVEL_LABELS.get(ent.get('risk_level'), ent.get('risk_level')))} |")
        add("")

    # Alcance
    add("## 2. Alcance: entidades cribadas")
    add("")
    entities = report.get("entities") or []
    add("| ID | Tipo | Nombre | Alias | Identificadores | Puntuacion | Nivel | Hallazgos |")
    add("|---|---|---|---|---|---:|---|---|")
    for ent in entities:
        ids_txt = "; ".join(f"{i.get('type')}: {i.get('value')}" for i in (ent.get("identifiers") or []) if isinstance(i, dict))
        alias_txt = "; ".join(ent.get("aliases") or [])
        add(f"| {md_cell(ent.get('entity_id'))} | {md_cell('Sociedad' if ent.get('kind') == 'company' else 'Persona')} | "
            f"{md_cell(ent.get('name'))} | {md_cell(alias_txt)} | {md_cell(ids_txt)} | "
            f"{md_cell(ent.get('risk_score'))} | {md_cell(RISK_LEVEL_LABELS.get(ent.get('risk_level'), ent.get('risk_level')))} | "
            f"{md_cell(', '.join(ent.get('finding_codes') or []))} |")
    add("")
    warnings = report.get("warnings") or []
    for w in warnings:
        add(f"> Aviso: {md_escape(w)}")
    if warnings:
        add("")

    # Cobertura de fuentes
    add("## 3. Cobertura de fuentes")
    add("")
    add("| Fuente | Categoria | Estado | Elementos | Cache | Fecha consulta | Detalle |")
    add("|---|---|---|---:|---|---|---|")
    for st in report.get("sources") or []:
        cache_txt = "si" if st.get("from_cache") else "no"
        if st.get("stale"):
            cache_txt += " (obsoleta)"
        add(f"| {md_cell(st.get('source'))} | {md_cell(st.get('category'))} | {md_cell(st.get('status'))} | "
            f"{md_cell(st.get('items'))} | {md_cell(cache_txt)} | {md_cell(st.get('retrieved_at'))} | {md_cell(st.get('detail'))} |")
    add("")
    cov = coverage or {}
    add(f"- Cobertura watchlists oficiales: {'OK' if cov.get('watchlist_coverage_ok') else 'INSUFICIENTE'} "
        f"({md_escape(', '.join(cov.get('official_watchlist_sources_ok') or []) or 'ninguna')})")
    add(f"- Cobertura noticias: {'OK' if cov.get('news_coverage_ok') else 'INSUFICIENTE'} "
        f"({md_escape(', '.join(cov.get('news_sources_ok') or []) or 'ninguna')})")
    add("")

    # Hallazgos
    add("## 4. Hallazgos")
    add("")
    findings = report.get("findings") or []
    if not findings:
        add("Sin hallazgos registrados.")
        add("")
    else:
        add("| ID | Severidad | Codigo | Entidad | Resumen |")
        add("|---|---|---|---|---|")
        for f in findings:
            add(f"| {md_cell(f.get('finding_id'))} | {md_cell(SEVERITY_LABELS.get(f.get('severity'), f.get('severity')))} | "
                f"{md_cell(f.get('code'))} | {md_cell((f.get('entity_id') or 'global') + (' · ' + f.get('entity_name', '') if f.get('entity_name') else ''))} | "
                f"{md_cell(f.get('summary'))} |")
        add("")
        for f in findings:
            sev = SEVERITY_LABELS.get(f.get("severity"), str(f.get("severity")))
            ent_txt = f" — {f.get('entity_id')} · {f.get('entity_name')}" if f.get("entity_id") else " — global"
            add(f"### {md_escape(f.get('finding_id'))} · {md_escape(f.get('code'))} · {md_escape(sev)}{md_escape(ent_txt)}")
            add("")
            add(md_escape(f.get("summary", "")))
            add("")
            lines.extend(_render_finding_details_md(f))
            add("")

    # Detalle por entidad
    add("## 5. Detalle por entidad")
    add("")
    for ent in entities:
        kind_label = "Sociedad" if ent.get("kind") == "company" else "Persona"
        add(f"### {md_escape(ent.get('entity_id'))} · {md_escape(ent.get('name'))} ({kind_label})")
        add("")
        add(f"- **Nivel:** {md_escape(RISK_LEVEL_LABELS.get(ent.get('risk_level'), ent.get('risk_level')))} "
            f"(puntuacion {md_escape(ent.get('risk_score'))}/100)")
        sb = ent.get("score_breakdown") or {}
        add(f"- **Desglose de puntuacion:** watchlist {md_escape(sb.get('watchlist'))} · "
            f"medios adversos {md_escape(sb.get('adverse_media'))} · registro {md_escape(sb.get('registry'))}")
        if ent.get("aliases"):
            add(f"- **Alias:** {md_escape('; '.join(ent.get('aliases') or []))}")
        if ent.get("identifiers"):
            add("- **Identificadores:** " + md_escape("; ".join(
                f"{i.get('type')}: {i.get('value')}" for i in ent.get("identifiers") or [] if isinstance(i, dict)
            )))
        if ent.get("country"):
            add(f"- **Pais:** {md_escape(ent.get('country'))}")
        if ent.get("roles"):
            role_txt = []
            for r in ent.get("roles") or []:
                if not isinstance(r, dict):
                    continue
                parts = [clean_text(r.get("type", ""), 60)]
                if r.get("company"):
                    parts.append(f"en {clean_text(r.get('company'), 200)}")
                if isinstance(r.get("percentage"), (int, float)):
                    parts.append(f"({r.get('percentage')}%)")
                role_txt.append(" ".join(p for p in parts if p))
            if role_txt:
                add(f"- **Roles/relaciones:** {md_escape('; '.join(role_txt))}")
        if ent.get("source_files"):
            add(f"- **Documentos fuente:** {md_escape('; '.join(ent.get('source_files') or []))}")
        if ent.get("notes"):
            add(f"- **Notas:** {md_escape('; '.join(ent.get('notes') or []))}")
        if ent.get("finding_ids"):
            add(f"- **Hallazgos:** {md_escape(', '.join(ent.get('finding_ids') or []))} "
                f"({md_escape(', '.join(ent.get('finding_codes') or []))})")
        add("")
        add("#### Coincidencias en listas / watchlists")
        add("")
        matches = ent.get("watchlist_matches") or []
        if not matches:
            add("Sin coincidencias en las listas consultadas (ver cobertura de fuentes).")
        else:
            add("| Hallazgo | Lista | Fuente | Entrada | Coincidencia | Score | Identificador | Homonimia |")
            add("|---|---|---|---|---|---:|---|---|")
            for m in matches:
                add(f"| {md_cell(m.get('finding_code'))} | {md_cell(m.get('list_type'))} | {md_cell(m.get('source'))} | "
                    f"{md_cell(m.get('primary_name'))} (ref. {md_cell(m.get('reference'))}) | "
                    f"{md_cell(m.get('match_type'))} sobre '{md_cell(m.get('matched_name'))}' | {md_cell(m.get('match_score'))} | "
                    f"{'si' if m.get('identifier_match') else 'no'} | {md_cell(m.get('homonym_risk'))} |")
            add("")
            add("> Coincidencias potenciales: verificar identidad (fecha de nacimiento, pais, identificadores, documentos) antes de concluir.")
        add("")
        add("#### Medios adversos / noticias")
        add("")
        adv = ent.get("adverse_media") or {}
        items = adv.get("items") or []
        if not items:
            add("Sin resultados de medios adversos en las fuentes consultadas (ver cobertura de fuentes).")
        else:
            sev_counts = adv.get("severity_counts") or {}
            add(f"Resultados devueltos: {adv.get('returned_hits', len(items))} (brutos: {adv.get('raw_hits', 0)}, "
                f"únicos: {adv.get('unique_hits', 0)}, descartados por antigüedad: {adv.get('dropped_old', 0)}, "
                f"duplicados: {adv.get('dropped_duplicate', 0)}, exceso de limite: {adv.get('dropped_over_limit', 0)}). "
                f"Severidad: crítico {sev_counts.get('critical', 0)}, alto {sev_counts.get('high', 0)}, "
                f"medio {sev_counts.get('medium', 0)}, bajo {sev_counts.get('low', 0)}. Puntos: {adv.get('points', 0)}.")
            add("")
            for item in items:
                sev = item.get("severity", "low")
                cat = CATEGORY_LABELS.get(item.get("category", ""), clean_text(item.get("category", ""), 60))
                date_txt = clean_text(item.get("published_date", ""), 20) or "fecha desconocida"
                srcs = ", ".join(item.get("sources") or [item.get("source", "")])
                add(f"- **[{md_escape(SEVERITY_LABELS.get(sev, sev))} · {md_escape(cat)}]** "
                    f"{md_link(item.get('url', ''), item.get('title', '') or '(sin titulo)')} "
                    f"— {md_escape(date_txt)} — fuentes: {md_escape(srcs)}"
                    + (f" — dominio: {md_escape(item.get('domain'))}" if item.get("domain") else ""))
                if item.get("excerpt"):
                    add(f"  - Extracto: {md_escape(item.get('excerpt'))}")
                if item.get("risk_keywords"):
                    add(f"  - Palabras clave: {md_escape(', '.join(item.get('risk_keywords') or []))}")
                nm = item.get("name_match") or {}
                add(f"  - Coincidencia de nombre en el texto: {md_escape(nm.get('label', 'none'))} "
                    f"(título: {'si' if nm.get('in_title') else 'no'}, texto: {'si' if nm.get('in_text') else 'no'}); "
                    f"consulta: {md_escape(', '.join(item.get('query_names') or []) or 'n/d')}")
        add("")
        add("#### Registro mercantil / fiscal (GLEIF / VIES)")
        add("")
        reg = ent.get("registry") or {}
        gleif = reg.get("gleif") or {}
        best = gleif.get("best_match") if isinstance(gleif.get("best_match"), dict) else None
        add(f"- **GLEIF:** estado `{clean_text(gleif.get('status', 'skipped'), 40)}`")
        if best:
            addr = best.get("address") or ", ".join(x for x in (best.get("city"), best.get("country")) if x)
            add(f"  - Mejor coincidencia LEI `{clean_text(best.get('lei', ''), 40)}`: {md_escape(best.get('legal_name', ''))} "
                f"(similitud {md_escape(best.get('name_similarity'))}, {md_escape(best.get('name_match', ''))}) — "
                f"estado entidad: {md_escape(best.get('entity_status', 'n/d'))}, registro: {md_escape(best.get('registration_status', 'n/d'))}"
                + (f", jurisdiccion: {md_escape(best.get('jurisdiction', ''))}" if best.get("jurisdiction") else "")
                + (f", direccion: {md_escape(addr)}" if addr else ""))
            if is_http_url(best.get("api_url")):
                add(f"  - Referencia: {md_link(best.get('api_url'), best.get('api_url'))}")
        elif gleif.get("queries"):
            add("  - Sin coincidencia de sociedad en GLEIF (puede no disponer de LEI).")
        vies = reg.get("vies") or {}
        checks = vies.get("checks") or []
        add(f"- **VIES:** estado `{clean_text(vies.get('status', 'skipped'), 40)}`")
        for chk in checks:
            if not isinstance(chk, dict):
                continue
            valid_txt = "válido" if chk.get("valid") is True else ("inválido" if chk.get("valid") is False else "no verificado")
            add(f"  - {md_escape(chk.get('country', ''))}{md_escape(chk.get('vat', ''))}: {valid_txt}"
                + (f" — nombre VIES: {md_escape(chk.get('name', ''))}" if chk.get("name") else "")
                + (f" — error: {md_escape(chk.get('error', ''))}" if chk.get("error") else ""))
        add("")

    # Metodologia
    method = report.get("methodology") or {}
    add("## 6. Metodologia")
    add("")
    for key in ("purpose", "entity_extraction", "name_matching", "adverse_media", "scoring", "human_review", "data_protection"):
        if method.get(key):
            add(f"- **{md_escape(key)}:** {md_escape(method.get(key))}")
    add("")
    add("### Limitaciones")
    add("")
    for lim in method.get("limitations") or []:
        add(f"- {md_escape(lim)}")
    add("")
    add("## 7. Aviso legal")
    add("")
    add(md_escape(report.get("legal_notice", LEGAL_NOTICE)))
    add("")
    return "\n".join(lines).rstrip() + "\n"


FINDINGS_CSV_COLUMNS = [
    "finding_id", "code", "severity", "classification", "bucket", "reason_codes",
    "entity_id", "entity_name", "entity_kind", "source", "summary", "url",
    "retrieved_at", "requires_human_review", "details_json",
]


def render_findings_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf, fieldnames=FINDINGS_CSV_COLUMNS, lineterminator="\n",
        quoting=csv.QUOTE_ALL, extrasaction="ignore",
    )
    writer.writeheader()
    for f in report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        reasons = f.get("reason_codes") or []
        reasons_str = ";".join(str(r) for r in reasons if r) if isinstance(reasons, list) else str(reasons)
        row = {
            "finding_id": sanitize_csv_cell(clean_text(f.get("finding_id", ""), 20)),
            "code": sanitize_csv_cell(clean_text(f.get("code", ""), 80)),
            "severity": sanitize_csv_cell(clean_text(f.get("severity", ""), 20)),
            "classification": sanitize_csv_cell(clean_text(f.get("classification", ""), 40)),
            "bucket": sanitize_csv_cell(clean_text(f.get("bucket", "manual_review"), 30)),
            "reason_codes": sanitize_csv_cell(clean_text(reasons_str, 300)),
            "entity_id": sanitize_csv_cell(clean_text(f.get("entity_id") or "", 20)),
            "entity_name": sanitize_csv_cell(clean_text(f.get("entity_name") or "", 300)),
            "entity_kind": sanitize_csv_cell(clean_text(f.get("entity_kind") or "", 20)),
            "source": sanitize_csv_cell(clean_text(f.get("source", ""), 100)),
            "summary": sanitize_csv_cell(clean_text(f.get("summary", ""), 500)),
            "url": sanitize_csv_cell(safe_url(f.get("url", ""), 1000)),
            "retrieved_at": sanitize_csv_cell(clean_text(f.get("retrieved_at", ""), 40)),
            "requires_human_review": "true" if f.get("requires_human_review", True) else "false",
            "details_json": sanitize_csv_cell(json.dumps(
                sanitize_json_value(f.get("details") or {}), ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )),
        }
        writer.writerow(row)
    return buf.getvalue()


def compute_exit_code(report: Dict[str, Any]) -> int:
    """Calcula el codigo de salida determinista: 20 degradada/incompleta > 10 alertas > 0 limpio."""
    overall = report.get("overall") or {}
    degraded = overall.get("degraded_sources") or []
    sources = report.get("sources") or []
    any_degraded = bool(degraded) or any(
        isinstance(st, dict) and st.get("status") in ("degraded", "incomplete", "unavailable")
        for st in sources
    )
    if any_degraded:
        return EXIT_SOURCE_DEGRADED
    if int(overall.get("alert_count") or 0) > 0 or int(overall.get("hard_hits_count") or 0) > 0:
        return EXIT_ALERTS_FOUND
    if float(overall.get("risk_score") or 0.0) >= 20.0:
        return EXIT_ALERTS_FOUND
    return EXIT_OK


def write_reports(report: Dict[str, Any], output_dir: Path, *, cache_dir: Optional[Path] = None, exit_code: Optional[int] = None) -> Dict[str, Any]:
    """Escribe edd_report.json/md, edd_findings.csv, edd_manifest.json y run_manifest.json."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_report = sanitize_json_value(report)
    resolved_exit = compute_exit_code(safe_report) if exit_code is None else int(exit_code)
    json_text = json.dumps(safe_report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    md_text = render_markdown(safe_report)
    csv_text = render_findings_csv(safe_report)
    files_payload: List[Tuple[str, str]] = [
        ("edd_report.json", json_text),
        ("edd_report.md", md_text),
        ("edd_findings.csv", csv_text),
    ]
    files_meta: List[Dict[str, Any]] = []
    for name, text in files_payload:
        write_utf8(output_dir / name, text)
        files_meta.append({
            "name": name,
            "bytes": len(text.encode("utf-8")),
            "sha256": sha256_text(text),
        })
    overall = safe_report.get("overall") or {}
    entities = safe_report.get("entities") or []
    sources = safe_report.get("sources") or []
    findings = safe_report.get("findings") or []
    paths = safe_report.get("paths") or {}
    run_manifest = sanitize_json_value(build_run_manifest(
        report=safe_report,
        files_meta=files_meta,
        output_dir=str(output_dir),
        cache_dir=str(cache_dir) if cache_dir is not None else clean_text(paths.get("cache_dir", ""), 500),
        exit_code=resolved_exit,
    ))
    write_utf8(output_dir / "run_manifest.json", json.dumps(run_manifest, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
    manifest = {
        "manifest_version": 2,
        "tool": EDD_VERSION,
        "rules_version": RULES_VERSION,
        "parser_version": PARSER_VERSION,
        "exit_code": resolved_exit,
        "generated_at": safe_report.get("generated_at"),
        "input": (safe_report.get("input") or {}).get("path"),
        "input_mode": (safe_report.get("input") or {}).get("mode"),
        "output_dir": str(output_dir),
        "files": files_meta,
        "outputs": {
            "report_json": "edd_report.json",
            "report_markdown": "edd_report.md",
            "findings_csv": "edd_findings.csv",
            "run_manifest": "run_manifest.json",
            "manifest": "edd_manifest.json",
        },
        "overall": {
            "risk_score": overall.get("risk_score"),
            "risk_level": overall.get("risk_level"),
            "risk_level_label": overall.get("risk_level_label"),
            "screening_complete": overall.get("screening_complete"),
            "degraded_sources": overall.get("degraded_sources") or [],
            "coverage": safe_report.get("coverage"),
        },
        "counts": {
            "entities": len(entities),
            "companies": sum(1 for e in entities if isinstance(e, dict) and e.get("kind") == "company"),
            "persons": sum(1 for e in entities if isinstance(e, dict) and e.get("kind") == "person"),
            "findings": len(findings),
            "findings_by_severity": overall.get("findings_by_severity"),
            "sources_total": len(sources),
            "sources_ok": sum(1 for s in sources if isinstance(s, dict) and s.get("status") == "ok"),
            "sources_partial": sum(1 for s in sources if isinstance(s, dict) and s.get("status") == "partial"),
            "sources_degraded": sum(1 for s in sources if isinstance(s, dict) and s.get("status") in ("degraded", "partial", "incomplete", "unavailable")),
            "sources_unavailable": sum(1 for s in sources if isinstance(s, dict) and s.get("status") in ("degraded", "incomplete", "unavailable")),
        },
        "cache": {
            "dir": str(cache_dir) if cache_dir is not None else clean_text(paths.get("cache_dir", ""), 500),
            "contains_pii_notice": (
                "La cache HTTP local contiene URLs de consulta con nombres de entidades (posible PII) y respuestas de fuentes; "
                "protejase con control de acceso y apliquese la politica de retencion/minimizacion."
            ),
        },
        "options": safe_report.get("options"),
        "warnings": safe_report.get("warnings") or [],
        "legal_notice": safe_report.get("legal_notice", LEGAL_NOTICE),
    }
    safe_manifest = sanitize_json_value(manifest)
    write_utf8(output_dir / "edd_manifest.json", json.dumps(safe_manifest, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
    return safe_manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kyb_edd.py",
        description=(
            "osint-edd-screener: criba sociedades, accionistas, directivos y entidades relacionadas en "
            "listas de sanciones, watchlists, debarment, jurisdicciones de riesgo, medios adversos y registros (GLEIF/VIES)."
        ),
        epilog=(
            "Codigos de salida: 0 limpio, 1 error inesperado, 2 error CLI/entrada, 10 alertas para revision, "
            "20 fuente degradada/incompleta (fail-closed). Aviso: resultados sujetos a revision humana (RGPD art. 22)."
        ),
    )
    parser.add_argument("--input", default=None, help="Ficha JSON standalone, analysis_bundle.json, documento o carpeta KYB")
    parser.add_argument("--output", required=True, help="Carpeta de salida para el informe EDD")
    parser.add_argument("--config", help="JSON de configuracion (se fusiona con los valores por defecto)")
    parser.add_argument("--entities", help="JSON con ficha estructurada (company, companies, persons, shareholders, directors)")
    parser.add_argument("--company", help="Nombre de sociedad adicional a cribar")
    parser.add_argument("--offline", action="store_true", default=None, help="Solo usa la cache local (no realiza peticiones de red)")
    parser.add_argument("--refresh", action="store_true", default=False, help="Ignora la cache fresca y fuerza la consulta a las fuentes")
    parser.add_argument("--no-news", action="store_true", default=False, help="Omite la busqueda de noticias (cobertura incompleta)")
    parser.add_argument("--no-watchlists", action="store_true", default=False, help="Omite listas de sanciones/watchlists (cobertura incompleta)")
    parser.add_argument("--no-registry", action="store_true", default=False, help="Omite la verificacion en registros GLEIF/VIES")
    parser.add_argument("--enable-public-rss", action="store_true", default=False, help="Activa Google News RSS y Bing News RSS")
    parser.add_argument("--enable-footprint", action="store_true", default=False, help="Activa comprobaciones RDAP, DNS (MX/NS/DMARC) y crt.sh")
    parser.add_argument("--since-days", type=int, default=None, help="Ventana temporal de busqueda de noticias en dias (por defecto 365)")
    parser.add_argument("--max-news-per-entity", type=int, default=None, help="Maximo de resultados de noticias por entidad (por defecto 40)")
    parser.add_argument("--timeout", type=float, default=None, help="Timeout HTTP en segundos (por defecto 20)")
    parser.add_argument("--contact", default=None, help="Contacto para el User-Agent (recomendado; tambien variable KYB_EDD_CONTACT)")
    parser.add_argument("--cache-dir", default=None, help="Carpeta de cache HTTP (por defecto <output>/cache)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.input and not args.entities and not args.company:
        print("Error: debe indicar al menos --input, --entities o --company", file=sys.stderr)
        return EXIT_INPUT_ERROR
    try:
        cfg = load_config(args.config)
    except EddInputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if args.since_days is not None and not (1 <= int(args.since_days) <= 3650):
        print("Error: --since-days debe estar entre 1 y 3650", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if args.max_news_per_entity is not None:
        if not (1 <= int(args.max_news_per_entity) <= 500):
            print("Error: --max-news-per-entity debe estar entre 1 y 500", file=sys.stderr)
            return EXIT_INPUT_ERROR
        cfg["news"]["max_hits_per_entity"] = int(args.max_news_per_entity)
    if args.timeout is not None:
        if not (args.timeout > 0 and args.timeout <= 300):
            print("Error: --timeout debe estar entre 0 y 300 segundos", file=sys.stderr)
            return EXIT_INPUT_ERROR
        cfg["timeout_seconds"] = float(args.timeout)
    if args.contact is not None:
        cfg["contact"] = clean_text(args.contact, 160)
    if args.enable_public_rss:
        cfg["sources"]["news"]["google_news_rss"] = True
        cfg["sources"]["news"]["bing_news_rss"] = True
    if args.enable_footprint:
        cfg.setdefault("sources", {}).setdefault("footprint", {})["enabled"] = True
    offline = bool(cfg.get("offline")) if args.offline is None else bool(args.offline)
    output_dir = Path(args.output)
    cache_dir = Path(args.cache_dir) if args.cache_dir else (
        Path(str(cfg["cache_dir"])) if clean_text(cfg.get("cache_dir", ""), 500) else output_dir / "cache"
    )
    since_days = int(args.since_days) if args.since_days is not None else int(cfg.get("since_days", 365))
    flags = {
        "offline": offline,
        "refresh": bool(args.refresh),
        "no_news": bool(args.no_news),
        "no_watchlists": bool(args.no_watchlists),
        "no_registry": bool(args.no_registry),
        "enable_public_rss": bool(args.enable_public_rss),
        "enable_footprint": bool(args.enable_footprint),
        "since_days": since_days,
        "max_news_per_entity": int((cfg.get("news") or {}).get("max_hits_per_entity", 40)),
    }
    client: Optional[HttpClient] = None
    try:
        prepared = prepare_entities(
            Path(args.input) if args.input else None, output_dir, entities_file=args.entities, company_override=args.company,
            max_companies=int(cfg.get("max_companies", 25)), max_persons=int(cfg.get("max_persons", 50)),
        )
        client = HttpClient(
            cache_dir,
            timeout=float(cfg.get("timeout_seconds", 20.0)),
            retries=int(cfg.get("retries", 2)),
            cache_ttl_hours=float(cfg.get("cache_ttl_hours", 12.0)),
            offline=offline,
            contact=clean_text(cfg.get("contact", ""), 160),
            bypass_cache=bool(args.refresh),
        )
        screening = run_screening(
            client, cfg, prepared,
            enabled_watchlists=not args.no_watchlists,
            enabled_news=not args.no_news,
            enabled_registry=not args.no_registry,
            since_days=since_days,
            now_dt=datetime.now(timezone.utc),
        )
        client.close()
        client = None
        report = build_report(
            prepared, screening, cfg, input_path=str(args.input or args.entities or args.company), output_dir=str(output_dir),
            cache_dir=str(cache_dir), flags=flags,
        )
        exit_code = compute_exit_code(report)
        write_reports(report, output_dir, cache_dir=cache_dir, exit_code=exit_code)
    except EddInputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        print(f"Error inesperado: {safe_error(exc)}", file=sys.stderr)
        return EXIT_UNEXPECTED_ERROR
    finally:
        if client is not None:
            client.close()
    overall = report.get("overall") or {}
    print(f"Informe EDD generado en: {output_dir}")
    print(
        f"Nivel global: {overall.get('risk_level_label', 'n/d')} (puntuacion {overall.get('risk_score', 0)}/100) | "
        f"Cobertura completa: {'si' if overall.get('screening_complete') else 'NO'} | "
        f"Entidades: {overall.get('entities_total', 0)} | Hallazgos: {overall.get('findings_total', 0)} | "
        f"Codigo salida: {exit_code}"
    )
    print("Archivos: edd_report.md, edd_report.json, edd_findings.csv, run_manifest.json, edd_manifest.json")
    return exit_code


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    sys.exit(main())









