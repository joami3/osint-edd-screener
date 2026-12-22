"""Validadores estructurales estrictos (fail-closed) para XML y CSV externos."""

from __future__ import annotations

import csv
import io
import re
from typing import Any

# defusedxml es OBLIGATORIO para parsear XML externo: sin fallback silencioso a xml.etree.ElementTree.
from defusedxml import ElementTree as DefusedET

XML_DANGEROUS_PREFIX_RE = re.compile(
    rb"<!\s*(?:DOCTYPE|ENTITY)",
    re.IGNORECASE,
)


def parse_xml_strict(data: bytes, *, max_bytes: int = 96 * 1024 * 1024) -> Any:
    """Parsea XML externo estrictamente con defusedxml rechazando DOCTYPE/ENTITY."""
    if not data:
        raise ValueError("XML vacio")
    if len(data) > max_bytes:
        raise ValueError("XML excede el tamano maximo")
    # El pre-filtro busca bytes ASCII: con BOM UTF-16/UTF-32 hay que decodificar antes de aplicarlo.
    # UTF-32 LE se comprueba primero porque su BOM empieza igual que el de UTF-16 LE.
    payloads = [data]
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        payloads.append(data.decode("utf-32", errors="ignore").encode("utf-8"))
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        payloads.append(data.decode("utf-16", errors="ignore").encode("utf-8"))
    if any(XML_DANGEROUS_PREFIX_RE.search(payload) for payload in payloads):
        raise ValueError("XML con DOCTYPE/ENTITY no permitido")
    # forbid_dtd cubre tambien codificaciones sin BOM que el pre-filtro por bytes no puede ver.
    return DefusedET.fromstring(data, forbid_dtd=True)


def looks_like_html(data: bytes) -> bool:
    """Detecta paginas de error HTML/JS disfrazadas de CSV/XML/JSON."""
    sample = data[:4096].lstrip().lower()
    if sample.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return True
    if b"<html" in sample and (b"</html>" in sample or b"<head" in sample or b"<body" in sample or b"<title" in sample):
        return True
    return False


def validate_ofac_sdn_csv(data: bytes) -> bytes:
    """Valida estructura real de OFAC sdn.csv (no basta con contener una coma)."""
    if not data or not data.strip():
        raise ValueError("OFAC SDN vacio")
    if looks_like_html(data):
        raise ValueError("OFAC SDN recibio HTML en lugar de CSV")
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        raise ValueError("OFAC SDN recibio XML/HTML en lugar de CSV")

    text = data.decode("utf-8-sig", errors="replace")
    # OFAC sdn.csv suele tener 12 columnas; admitimos al menos 3 en fixtures compactos
    # pero exigimos filas con ent_num numerico, nombre no vacio y >=3 columnas.
    valid_rows = 0
    invalid_nonempty = 0
    inspected_nonempty = 0
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if inspected_nonempty >= 500:
            break
        if not row or all(not c.strip() or c.strip() == "\x1a" for c in row):
            continue
        inspected_nonempty += 1
        first = row[0].strip().strip('"')
        second = row[1].strip().strip('"') if len(row) > 1 else ""
        if len(row) >= 3 and first.isdigit() and second:
            valid_rows += 1
        else:
            invalid_nonempty += 1
    # Mayoria de filas validas: con 500 filas inspeccionadas, dos aciertos sueltos no bastan.
    if valid_rows == 0 or invalid_nonempty > valid_rows:
        raise ValueError("OFAC SDN no cumple estructura CSV valida (ent_num numerico, nombre, >=3 columnas)")
    return data


def validate_uk_ofsi_csv(data: bytes) -> bytes:
    """Valida cabecera real del CSV de UK OFSI / FCDO Sanctions List."""
    if not data or not data.strip():
        raise ValueError("UK OFSI vacio")
    if looks_like_html(data):
        raise ValueError("UK OFSI recibio HTML en lugar de CSV")
    text = data.decode("utf-8-sig", errors="replace")
    rows = list(csv.reader(io.StringIO(text[:200_000])))
    for row in rows[:15]:
        cleaned = {c.strip() for c in row}
        if "Unique ID" in cleaned and "Name type" in cleaned:
            return data
    raise ValueError("CSV UK OFSI sin cabecera reconocible ('Unique ID', 'Name type')")


def validate_eu_fsf_xml(data: bytes) -> bytes:
    """Valida que EU FSF sea XML bien formado con raiz export y elementos sanctionEntity."""
    if not data or not data.strip():
        raise ValueError("EU FSF vacio")
    if looks_like_html(data):
        raise ValueError("EU FSF recibio HTML en lugar de XML")
    root = parse_xml_strict(data, max_bytes=128 * 1024 * 1024)
    root_local = root.tag.split("}", 1)[-1].lower() if isinstance(root.tag, str) else ""
    if root_local not in ("export", "sanctionsentity", "sanctions"):
        raise ValueError(f"EU FSF con elemento raiz inesperado: '{root_local}'")
    has_entity = any(
        isinstance(el.tag, str) and el.tag.split("}", 1)[-1] == "sanctionEntity"
        for el in root.iter()
    )
    if not has_entity:
        raise ValueError("EU FSF sin elementos 'sanctionEntity'")
    # Devuelve bytes, no el arbol: el parser de kyb_edd.py vuelve a parsear el documento. Es un doble
    # parseo asumido (coste de CPU) para mantener validacion y extraccion desacopladas.
    return data


def validate_un_xml(data: bytes) -> bytes:
    """Valida que UN SC sea XML bien formado con CONSOLIDATED_LIST."""
    if not data or not data.strip():
        raise ValueError("UN SC vacio")
    if looks_like_html(data):
        raise ValueError("UN SC recibio HTML en lugar de XML")
    root = parse_xml_strict(data, max_bytes=96 * 1024 * 1024)
    root_local = root.tag.split("}", 1)[-1].upper() if isinstance(root.tag, str) else ""
    if "CONSOLIDATED" not in root_local:
        raise ValueError(f"UN SC con raiz inesperada: '{root_local}'")
    # Mismo compromiso de doble parseo que en validate_eu_fsf_xml.
    return data
