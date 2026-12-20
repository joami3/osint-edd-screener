"""Utilidades puras de normalizacion, saneamiento CSV/Markdown/URL y hashing."""

from __future__ import annotations

import hashlib
import re
import unicodedata
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CSV_FORMULA_START_CHARS = ("=", "+", "-", "@")
CSV_DANGEROUS_LEADING_RAW = ("\t", "\r")


def fold_text(value: Any) -> str:
    """Minusculas sin acentos para comparaciones deterministas."""
    if value is None:
        return ""
    decomposed = unicodedata.normalize("NFKD", str(value).lower())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def norm_space(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def clean_text(value: Any, max_chars: int = 500) -> str:
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = CONTROL_RE.sub("", text)
    text = re.sub(r"\s+", " ", text).strip()
    if max_chars > 0 and len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "..."
    return text


def sanitize_csv_cell(value: Any) -> str:
    """Neutraliza inyeccion de formulas CSV (Excel / LibreOffice / Sheets).

    Protege celdas que comienzan por '=', '+', '-', '@', '\\t' o '\\r',
    incluyendo prefijos con espacios/tabs/CR antes del caracter disparador.
    """
    text = "" if value is None else str(value)
    if not text:
        return ""
    if text[0] in CSV_DANGEROUS_LEADING_RAW or text[0] in CSV_FORMULA_START_CHARS:
        return "'" + text
    stripped = text.lstrip(" \t\r\n")
    if stripped and stripped[0] in CSV_FORMULA_START_CHARS:
        return "'" + text
    return text


def is_http_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def safe_url(url: Any, max_chars: int = 1000) -> str:
    text = clean_text(url, max_chars)
    return text if is_http_url(text) else ""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def iso_utc(dt: datetime | None = None) -> str:
    value = dt if dt is not None else datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_domain(raw: str) -> str:
    """Extrae y normaliza un nombre de dominio en minusculas sin esquema ni ruta."""
    if not raw:
        return ""
    value = str(raw).strip().lower()
    if "://" in value:
        try:
            value = urllib.parse.urlsplit(value).netloc.lower()
        except ValueError:
            return ""
    value = value.split("@")[-1]
    value = value.split(":")[0]
    value = value.split("/")[0]
    value = value.strip(".")
    if value.startswith("www."):
        value = value[4:]
    if not value or "." not in value:
        return ""
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", value):
        return ""
    return value
