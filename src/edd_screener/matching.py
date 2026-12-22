"""Entity resolution, normalizacion societaria, similitud de nombres y reason_codes auditables."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from functools import lru_cache
from typing import Any

from edd_screener.countries import country_code
from edd_screener.identifiers import (
    MIN_ID_MATCH_LENGTH,
    build_identifier_record,
    namespaces_compatible,
)
from edd_screener.text_utils import clean_text, fold_text

LEGAL_SUFFIX_WORDS: frozenset[str] = frozenset({
    "sl", "sa", "sau", "slu", "sll", "slne", "sas", "sc", "scp", "scoop", "cb", "scc",
    "llc", "ltd", "limited", "inc", "incorporated", "corp", "corporation", "plc", "gmbh",
    "ag", "bv", "nv", "sarl", "srl", "spa", "sapa", "sociedad", "anonima", "anonimas",
    "limitada", "limitadas", "unipersonal", "co", "company", "llp", "lp", "pte", "pty",
    "holdings", "holding", "group", "grupo", "oy", "ab", "aps", "as", "kft", "zrt",
    "sro", "spzoo", "ltda", "eirl",
})

# Sufijos estrictamente juridicos que se eliminan al normalizar nombres societarios.
CORE_LEGAL_SUFFIX_WORDS: frozenset[str] = frozenset({
    "sl", "sa", "sau", "slu", "sll", "slne", "sas", "sc", "scp", "scoop", "cb", "scc",
    "llc", "ltd", "limited", "inc", "incorporated", "corp", "corporation", "plc", "gmbh",
    "ag", "bv", "nv", "sarl", "srl", "spa", "sapa", "sociedad", "anonima", "anonimas",
    "limitada", "limitadas", "unipersonal", "co", "company", "llp", "lp", "pte", "pty",
})

NAME_STOPWORDS: frozenset[str] = frozenset({
    "de", "del", "la", "las", "los", "el", "y", "e", "en", "con", "para", "por", "the",
    "of", "and", "for", "a", "an", "und", "et", "da", "do", "dos", "das",
})

# Palabras frecuentes en razones sociales: compartirlas no indica que dos sociedades sean la misma.
GENERIC_COMPANY_WORDS: frozenset[str] = frozenset({
    "global", "international", "internacional", "worldwide", "holding", "holdings", "group", "grupo",
    "capital", "trading", "trade", "commercial", "comercial", "investment", "investments", "inversion",
    "inversiones", "partners", "partner", "associates", "asociados", "ventures", "enterprise", "enterprises",
    "empresa", "empresas", "industries", "industrias", "management", "gestion", "consulting", "consultants",
    "consultores", "consultoria", "services", "service", "servicios", "servicio", "solutions", "soluciones",
    "systems", "sistemas", "finance", "financial", "financiera", "compania",
})

# Abreviaturas habituales en registros y listas.
COMPANY_ABBREVIATIONS: dict[str, str] = {
    "hnos": "hermanos", "hno": "hermanos", "cia": "compania", "intl": "international",
    "bros": "brothers", "assoc": "associates", "mgmt": "management", "svcs": "services",
}

PERSON_ABBREVIATIONS: dict[str, str] = {
    "ma": "maria", "fco": "francisco", "fca": "francisca", "ant": "antonio",
    "mohd": "mohammed", "muhd": "mohammed",
}

# Particulas de dos o tres letras que no deben leerse como iniciales.
_NAME_PARTICLES = frozenset({
    "al", "el", "bin", "ben", "ibn", "abu", "van", "von", "der", "den", "di", "du", "le", "lo",
})

# Puntuaciones por debajo del umbral por defecto (80): se informan, pero no generan coincidencia.
CONFLICT_SCORE = 76.0
GENERIC_ONLY_SCORE = 60.0


@dataclass(frozen=True)
class ResolutionDecision:
    """Resultado auditable de comparacion entre entidad y candidato."""

    score: float
    match_type: str
    bucket: str  # hard_hit | manual_review | discarded
    reason_codes: tuple[str, ...]
    jaccard: float
    identifier_matched: bool
    jurisdiction_match: bool | None


def collapse_dotted_abbrev(name: str) -> str:
    def repl(match: re.Match[str]) -> str:
        return match.group(0).replace(".", "").replace(" ", "")

    return re.sub(r"(?i)(?<![a-z0-9])(?:[a-z]\.\s*){2,}", repl, name)


def clean_company_suffix(name: str, max_chars: int = 200) -> str:
    text = clean_text(name, max_chars)
    if not text:
        return ""
    text = collapse_dotted_abbrev(text)
    text = re.sub(
        r"\b(?:sociedad\s+anonima(?:\s+unipersonal)?|sociedad\s+limitada(?:\s+unipersonal)?|sociedad\s+limitada\s+nueva\s+empresa)\b",
        "",
        text,
        flags=re.IGNORECASE,
    )
    tokens = re.findall(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ0-9]+", text)
    while tokens and fold_text(tokens[-1]) in CORE_LEGAL_SUFFIX_WORDS:
        tokens.pop()
    while tokens and fold_text(tokens[-1]) in {"de", "y", "del"}:
        tokens.pop()
    result = " ".join(tokens).strip()
    return result or clean_text(name, max_chars)


def name_tokens(name: str, kind: str = "company") -> list[str]:
    folded = fold_text(collapse_dotted_abbrev(clean_text(name, 300)))
    tokens = re.findall(r"[a-z0-9]+", folded)
    tokens = [t for t in tokens if t not in NAME_STOPWORDS]
    if kind == "company":
        stripped = list(tokens)
        while stripped and stripped[-1] in CORE_LEGAL_SUFFIX_WORDS:
            stripped.pop()
        if stripped:
            tokens = stripped
    return tokens


def token_jaccard(tokens_a: Sequence[str], tokens_b: Sequence[str]) -> float:
    sa, sb = set(tokens_a), set(tokens_b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


# Equivalencias de transliteracion, aplicadas a los dos nombres antes de comparar tokens distintos.
_TRANSLITERATION_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), replacement) for pattern, replacement in (
        (r"ks", "x"), (r"ph", "f"), (r"kh", "h"), (r"q", "k"), (r"ck", "k"), (r"c(?![eihy])", "k"),
        (r"ff$", "v"), (r"w", "v"), (r"ou", "u"), (r"oo", "u"), (r"ee", "i"), (r"y", "i"),
        (r"^ie", "e"), (r"(.)\1+", r"\1"),
    )
)
_VOWELS_RE = re.compile(r"[aeiou]")
_DOTTED_INITIALS_RE = re.compile(r"(?<![a-z0-9])(?:[a-z]\.\s*)+")


@lru_cache(maxsize=65536)
def _transliteration_key(token: str) -> str:
    for pattern, replacement in _TRANSLITERATION_RULES:
        token = pattern.sub(replacement, token)
    return token


@lru_cache(maxsize=65536)
def _token_quality(a: str, b: str, person: bool) -> float:
    """Parecido entre dos tokens: 1.0 iguales, 0.0 distintos, intermedio si parecen variantes."""
    if a == b:
        return 1.0
    if person and (a in PERSON_ABBREVIATIONS) != (b in PERSON_ABBREVIATIONS):
        expanded = [PERSON_ABBREVIATIONS.get(tok, tok) for tok in (a, b)]
        return min(0.95, _token_quality(expanded[0], expanded[1], person))
    if min(len(a), len(b)) < 4:
        return 0.0
    key_a, key_b = _transliteration_key(a), _transliteration_key(b)
    if key_a == key_b:
        return 0.95
    # Mas de una letra de diferencia de longitud suele ser otra palabra (Martin / Martinez).
    if key_a[:1] != key_b[:1] or abs(len(key_a) - len(key_b)) > 1:
        return 0.0
    first, second = sorted((key_a, key_b))  # ratio() no es simetrico
    ratio = SequenceMatcher(None, first, second).ratio()
    if ratio >= 0.85:
        return ratio
    # En nombres de persona las vocales varian segun la transcripcion (Mohamed / Muhammad).
    consonants = _VOWELS_RE.sub("", key_a)
    if person and len(consonants) >= 4 and consonants == _VOWELS_RE.sub("", key_b) and len(key_a) == len(key_b):
        return 0.87
    return 0.0


def _comparison_tokens(name: str, kind: str) -> list[str]:
    """Tokens de `name_tokens`, con las iniciales separadas (personas) o las abreviaturas desarrolladas (sociedades)."""
    if kind == "company":
        return [COMPANY_ABBREVIATIONS.get(tok, tok) for tok in name_tokens(name, kind)]
    text = fold_text(clean_text(name, 300))
    # Las iniciales con punto se conservan aunque coincidan con una particula ("A.", "E.").
    dotted = [m.group(0) for m in _DOTTED_INITIALS_RE.finditer(text)]
    initials = re.findall(r"[a-z]", "".join(dotted))
    words = re.findall(r"[a-z0-9]+", _DOTTED_INITIALS_RE.sub(" ", text))
    return initials + [w for w in words if w not in NAME_STOPWORDS]


def _split_joined_initials(tokens: list[str], other: list[str]) -> list[str]:
    """Separa "ja" en "j", "a" solo si el otro nombre tiene seguidas dos palabras con esas iniciales."""
    result: list[str] = []
    for tok in tokens:
        spelled = 2 <= len(tok) <= 3 and tok.isalpha() and tok not in other and tok not in _NAME_PARTICLES and any(
            all(len(w) > 1 and w not in tokens and w[0] == c for w, c in zip(other[i:i + len(tok)], tok, strict=True))
            for i in range(len(other) - len(tok) + 1)
        )
        result.extend(tok if spelled else [tok])
    return result


def _join_compounds(tokens: list[str], other: list[str], person: bool) -> list[str]:
    """Une tokens contiguos cuando juntos equivalen a uno del otro nombre ("Wei Ming" / "Weiming")."""
    result = list(tokens)
    for target in other:
        if len(target) < 5 or target in result:
            continue
        for size in (2, 3):
            for i in range(len(result) - size + 1):
                parts = result[i:i + size]
                if any(len(p) < 2 or p in other for p in parts):
                    continue
                if _token_quality("".join(parts), target, person) > 0.0:
                    result[i:i + size] = ["".join(parts)]
                    break
            else:
                continue
            break
    return result


@dataclass(frozen=True)
class _Alignment:
    pairs: tuple[tuple[str, str, float], ...]
    rest_a: tuple[str, ...]
    rest_b: tuple[str, ...]
    initials: int


def _align(ta: Sequence[str], tb: Sequence[str], person: bool) -> _Alignment:
    """Empareja tokens uno a uno: primero iguales, despues variantes por parecido y por ultimo iniciales."""
    rest_a, rest_b = list(ta), list(tb)
    pairs: list[tuple[str, str, float]] = []

    def take(a: str, b: str, quality: float) -> None:
        rest_a.remove(a)
        rest_b.remove(b)
        pairs.append((a, b, quality))

    for tok in ta:
        if tok in rest_b:
            take(tok, tok, 1.0)
    variants = sorted(
        ((_token_quality(a, b, person), a, b) for a in rest_a for b in rest_b),
        key=lambda item: (-item[0], *sorted(item[1:])),
    )
    for quality, a, b in variants:
        if quality > 0.0 and a in rest_a and b in rest_b:
            take(a, b, quality)
    initials = 0
    for a in list(rest_a):
        match = next((b for b in rest_b if (len(a) == 1) != (len(b) == 1) and a[0] == b[0]), None)
        if match is not None:
            take(a, match, 1.0)
            initials += 1
    return _Alignment(tuple(pairs), tuple(rest_a), tuple(rest_b), initials)


def name_similarity(name_a: str, name_b: str, kind: str = "company") -> tuple[float, str]:
    """Similitud conservadora de nombres (0-100) y etiqueta exact/strong/partial/none.

    - `exact` (100 o 97): mismos tokens, en el mismo orden o en otro.
    - `strong`/`partial` (>= 80): un nombre contiene al otro, admitiendo iniciales, abreviaturas,
      compuestos y variantes de transliteracion; o coinciden tres tokens distintivos y difiere uno.
    - < 80: solo comparten palabras genericas, o cada nombre tiene un token distintivo que contradice al otro.
    """
    original_a, original_b = name_tokens(name_a, kind), name_tokens(name_b, kind)
    if not original_a or not original_b:
        return 0.0, "none"
    if original_a == original_b:
        return 100.0, "exact"
    if set(original_a) == set(original_b):
        return 97.0, "exact"

    person = kind != "company"
    ta, tb = _comparison_tokens(name_a, kind), _comparison_tokens(name_b, kind)
    if person:
        ta, tb = _split_joined_initials(ta, tb), _split_joined_initials(tb, ta)
    ta, tb = _join_compounds(ta, tb, person), _join_compounds(tb, ta, person)
    # Iguales tras normalizar: no es "exact", que en sociedades puede convertirse en hit duro.
    if sorted(ta) == sorted(tb):
        return 95.0, "strong"
    if len(ta) == 1 and len(tb) == 1:
        # Un unico token solo admite coincidencia exacta (ya comprobada).
        return 0.0, "none"

    def distinctive(tokens: Iterable[str]) -> list[str]:
        return [t for t in tokens if person or t not in GENERIC_COMPANY_WORDS]

    aligned = _align(ta, tb, person)
    full = [p for p in aligned.pairs if len(p[0]) > 1 and len(p[1]) > 1]
    shared = distinctive(a for a, _, _ in full)
    if not shared:
        return (GENERIC_ONLY_SCORE, "none") if full else (0.0, "none")

    quality = sum(q for _, _, q in aligned.pairs) / len(aligned.pairs)
    ratio = min(len(ta), len(tb)) / max(len(ta), len(tb))
    bonus = 1.5 if aligned.initials else 0.0

    if not aligned.rest_a and not aligned.rest_b:
        if quality < 1.0:
            score = round(min(92.0, 100.0 * quality), 1)
        else:
            score = 93.0 if aligned.initials else 91.0
        return score, "strong" if score >= 90.0 else "partial"

    if not aligned.rest_a or not aligned.rest_b:
        smaller = ta if not aligned.rest_a else tb
        if len(smaller) == 1 and len(smaller[0]) < 5:
            return 0.0, "none"
        score = round(min(87.5, 80.0 + 8.0 * ratio + bonus) * quality, 1)
        return score, "partial"

    # Ambos nombres tienen tokens sin pareja: hay una contradiccion.
    if min(len(aligned.rest_a), len(aligned.rest_b)) > 1:
        return 0.0, "none"
    generic_conflict = not distinctive(aligned.rest_a) or not distinctive(aligned.rest_b)
    if len(shared) >= 3 or (generic_conflict and len(shared) >= 2):
        return round(min(84.5, 78.0 + 6.0 * ratio) * quality, 1), "partial"
    if len(aligned.pairs) >= 2:
        return round(CONFLICT_SCORE * quality, 1), "partial"
    return 0.0, "none"


def compare_identifiers(
    entity_idents: Sequence[dict[str, Any]],
    entry_idents: Sequence[dict[str, Any]],
) -> tuple[bool, str, str]:
    """Compara identificadores tipados exigiendo longitud >= MIN_ID_MATCH_LENGTH y namespace compatible.

    Devuelve (matched, namespace, normalized_value).
    """
    parsed_entity = []
    for raw in entity_idents:
        if not isinstance(raw, dict):
            continue
        rec = build_identifier_record(str(raw.get("type", "")), raw.get("value", ""))
        if rec is not None and len(rec.normalized) >= MIN_ID_MATCH_LENGTH:
            parsed_entity.append(rec)
    if not parsed_entity:
        return False, "", ""

    parsed_entry = []
    for raw in entry_idents:
        if not isinstance(raw, dict):
            continue
        rec = build_identifier_record(str(raw.get("type", "")), raw.get("value", ""))
        if rec is not None and len(rec.normalized) >= MIN_ID_MATCH_LENGTH:
            parsed_entry.append(rec)
    if not parsed_entry:
        return False, "", ""

    for ent_rec in parsed_entity:
        for e_rec in parsed_entry:
            if ent_rec.normalized == e_rec.normalized and namespaces_compatible(ent_rec.namespace, e_rec.namespace):
                return True, ent_rec.namespace, ent_rec.normalized
    return False, "", ""


def _jurisdiction_overlap(entity_countries: Iterable[str], entry_countries: Iterable[str]) -> bool | None:
    """True si comparten pais, False si no, None si falta el dato o hay algun pais sin reconocer."""
    # Un pais no reconocido se conserva como texto: puede coincidir literalmente, pero no contradice.
    entity = {country_code(c) or fold_text(c).strip() for c in entity_countries if fold_text(c).strip()}
    entry = {country_code(c) or fold_text(c).strip() for c in entry_countries if fold_text(c).strip()}
    if entity & entry:
        return True
    if not entity or not entry or not all(country_code(c) for c in entity | entry):
        return None
    return False


def evaluate_match_decision(
    *,
    entity_name: str,
    entry_name: str,
    entity_kind: str,
    score: float,
    match_type: str,
    identifier_matched: bool,
    matched_namespace: str = "",
    entity_countries: Sequence[str] = (),
    entry_countries: Sequence[str] = (),
    min_score: float = 80.0,
) -> ResolutionDecision:
    """Produce clasificacion auditable (hard_hit / manual_review / discarded) y reason_codes."""
    ta = name_tokens(entity_name, entity_kind)
    tb = name_tokens(entry_name, entity_kind)
    jac = round(token_jaccard(ta, tb), 3)
    juris_match = _jurisdiction_overlap(entity_countries, entry_countries)
    reasons: list[str] = []

    if identifier_matched:
        ns_code = {
            "LEI": "EXACT_LEI",
            "VAT/CIF": "EXACT_VAT",
            "BIC": "EXACT_BIC",
            "tax_id": "EXACT_TAX_ID",
            "doc_id": "EXACT_DOC_ID",
            "sanctions_uid": "EXACT_SANCTIONS_UID",
            "imo": "EXACT_IMO",
        }.get(matched_namespace, "EXACT_ID")
        reasons.append(ns_code)
        if juris_match is True:
            reasons.append("JURISDICTION_MATCH")
        elif juris_match is False:
            reasons.append("JURISDICTION_MISMATCH")
        return ResolutionDecision(
            score=100.0,
            match_type="identifier",
            bucket="hard_hit",
            reason_codes=tuple(reasons),
            jaccard=jac,
            identifier_matched=True,
            jurisdiction_match=juris_match,
        )

    if score < min_score:
        reasons.append("BELOW_MIN_SCORE")
        return ResolutionDecision(
            score=round(float(score), 1),
            match_type=match_type,
            bucket="discarded",
            reason_codes=tuple(reasons),
            jaccard=jac,
            identifier_matched=False,
            jurisdiction_match=juris_match,
        )

    if match_type == "exact":
        reasons.append("EXACT_NAME")
        if ta != tb and set(ta) == set(tb):
            reasons.append("TOKEN_ORDER_INSENSITIVE")
    elif jac >= 0.75:
        reasons.append("TOKEN_JACCARD_HIGH")
    elif match_type == "strong":
        reasons.append("FUZZY_NAME_STRONG")
    else:
        reasons.append("FUZZY_NAME_PARTIAL")

    if juris_match is True:
        reasons.append("JURISDICTION_MATCH")
    elif juris_match is False:
        reasons.append("JURISDICTION_MISMATCH")
    else:
        reasons.append("NAME_MATCH_NO_JURISDICTION")

    if entity_kind == "company" and match_type == "exact" and juris_match is True:
        bucket = "hard_hit"
    else:
        bucket = "manual_review"

    return ResolutionDecision(
        score=round(float(score), 1),
        match_type=match_type,
        bucket=bucket,
        reason_codes=tuple(reasons),
        jaccard=jac,
        identifier_matched=False,
        jurisdiction_match=juris_match,
    )
