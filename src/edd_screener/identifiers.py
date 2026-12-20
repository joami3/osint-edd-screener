"""Namespaces tipados de identificadores y validacion de formato/checksum."""

from __future__ import annotations

import re
from typing import Any

from edd_screener.models import IdentifierRecord
from edd_screener.text_utils import fold_text

EU_VAT_PREFIXES = frozenset({
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "EL",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI",
    "ES", "SE", "XI",
})

LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
BIC_RE = re.compile(r"^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?$")
ES_CIF_NIF_RE = re.compile(r"^(?:[ABCDEFGHJNPQRSUVW]\d{7}[0-9A-J]|[0-9XYZ]\d{7}[TRWAGMYFPDXBNJZSQVHLCKE])$")
IMO_RE = re.compile(r"^\d{7}$")

MIN_ID_MATCH_LENGTH = 5


def normalize_id_value(value: Any) -> str:
    """Normaliza un identificador dejando solo caracteres alfanumericos A-Z0-9."""
    return re.sub(r"[^A-Z0-9]", "", fold_text(value).upper())


def validate_lei_checksum(value: str) -> bool:
    """Valida LEI segun ISO 17442 (mod-97-10)."""
    norm = normalize_id_value(value)
    if not LEI_RE.fullmatch(norm):
        return False
    converted = []
    for ch in norm:
        if ch.isdigit():
            converted.append(ch)
        else:
            converted.append(str(ord(ch) - 55))
    try:
        return int("".join(converted)) % 97 == 1
    except ValueError:
        return False


def validate_bic(value: str) -> bool:
    norm = normalize_id_value(value)
    return bool(BIC_RE.fullmatch(norm))


def parse_eu_vat(raw_value: str, default_country: str = "ES") -> tuple[str, str] | None:
    """Separa prefijo de pais UE y cuerpo VAT/CIF sin duplicar el prefijo.

    Soporta formatos alfanumericos (ej. ESB12345678, NLA123456789B01, FRXX999999999)
    y normaliza Grecia (GR -> EL) para consultas VIES.
    """
    raw = normalize_id_value(raw_value)
    if len(raw) < MIN_ID_MATCH_LENGTH:
        return None
    if len(raw) >= 4 and raw[:2].isalpha() and raw[:2] in EU_VAT_PREFIXES:
        prefix = "EL" if raw[:2] == "GR" else raw[:2]
        body = raw[2:]
        if len(body) >= MIN_ID_MATCH_LENGTH and any(ch.isdigit() for ch in body):
            # Evitar confundir un CIF espanol/nombre arbitrario sin prefijo pais:
            # para ES, si raw tiene 9 chars y coincide con CIF/NIF sin prefijo pais,
            # no arrancar los dos primeros caracteres.
            if prefix == "ES" and len(raw) == 9 and ES_CIF_NIF_RE.fullmatch(raw):
                return "ES", raw
            return prefix, body
    cc = normalize_id_value(default_country)[:2]
    if cc == "GR":
        cc = "EL"
    if cc not in EU_VAT_PREFIXES:
        return None
    return cc, raw


def classify_identifier_namespace(raw_type: str, normalized: str) -> str:
    """Asigna un namespace canonico a partir del tipo declarado y la forma del valor."""
    t = re.sub(r"[^a-z0-9]+", "_", fold_text(raw_type)).strip("_")
    if "lei" in t or (not t and LEI_RE.fullmatch(normalized)):
        return "LEI"
    if any(tok in t for tok in ("bic", "swift")):
        return "BIC"
    if any(tok in t for tok in ("vat", "cif", "nif", "iva", "nie", "vat_id", "nif_cif")):
        return "VAT/CIF"
    if any(tok in t for tok in ("tax", "tin", "ein", "fiscal", "rfc", "cnpj", "utr")):
        return "tax_id"
    if any(tok in t for tok in ("sanction", "ofac", "sdn", "eu_ref", "un_ref", "uk_ref", "reference", "uid", "program_id")):
        return "sanctions_uid"
    if any(tok in t for tok in ("passport", "national_id", "doc", "dni", "id_card", "document", "cedul")):
        return "doc_id"
    if "imo" in t:
        return "imo"
    if any(tok in t for tok in ("reg", "registration", "company_number", "SIREN", "siren", "siret", "hrb")):
        return "registration"
    return "other"


def build_identifier_record(raw_type: str, raw_value: Any) -> IdentifierRecord | None:
    """Construye un IdentifierRecord tipado; devuelve None si esta vacio."""
    text = str(raw_value or "").strip()
    if not text:
        return None
    norm = normalize_id_value(text)
    if not norm:
        return None
    namespace = classify_identifier_namespace(raw_type, norm)
    valid_format = len(norm) >= MIN_ID_MATCH_LENGTH
    checksum_valid: bool | None = None
    if namespace == "LEI":
        valid_format = bool(LEI_RE.fullmatch(norm))
        checksum_valid = validate_lei_checksum(norm) if valid_format else False
    elif namespace == "BIC":
        valid_format = bool(BIC_RE.fullmatch(norm))
    elif namespace == "imo":
        valid_format = bool(IMO_RE.fullmatch(norm))
    elif namespace == "VAT/CIF":
        valid_format = len(norm) >= MIN_ID_MATCH_LENGTH and any(ch.isdigit() for ch in norm)
    return IdentifierRecord(
        namespace=namespace,
        raw_type=raw_type.strip(),
        value=text,
        normalized=norm,
        valid_format=valid_format,
        checksum_valid=checksum_valid,
    )


def namespaces_compatible(ns_a: str, ns_b: str) -> bool:
    """Determina si dos identificadores pueden compararse de forma segura por igualdad exacta."""
    if not ns_a or not ns_b:
        return True
    if ns_a == ns_b:
        return True
    # VAT/CIF y tax_id pueden solaparse en fuentes heterogeneas.
    compatible_groups = (
        frozenset({"VAT/CIF", "tax_id"}),
        frozenset({"doc_id", "other"}),
    )
    return any(ns_a in grp and ns_b in grp for grp in compatible_groups)
