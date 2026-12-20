"""Entity resolution, normalizacion societaria, similitud de nombres y reason_codes auditables."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any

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


def _greedy_token_match(tokens_a: Sequence[str], tokens_b: Sequence[str], allow_initial: bool = False) -> tuple[int, bool]:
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


def name_similarity(name_a: str, name_b: str, kind: str = "company") -> tuple[float, str]:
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
        return 0.0, "none"
    if set(ta) == set(tb):
        return 97.0, "exact"
    smaller, larger = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if len(smaller) >= 2 or (len(smaller) == 1 and len(smaller[0]) >= 5):
        matched, used_initial = _greedy_token_match(smaller, larger, allow_initial=True)
        if matched == len(smaller):
            if len(smaller) == len(larger):
                score = 93.0 if used_initial else 91.0
                return score, "strong"
            ratio = len(smaller) / float(len(larger))
            score = round(min(87.5, 80.0 + 8.0 * ratio + (1.5 if used_initial else 0.0)), 1)
            return score, "partial"
        if len(smaller) >= 3 and matched >= len(smaller) - 1:
            ratio = len(smaller) / float(len(larger))
            return round(min(84.5, 78.0 + 6.0 * ratio + (1.0 if used_initial else 0.0)), 1), "partial"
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
    ec = {fold_text(c).strip() for c in entity_countries if fold_text(c).strip()}
    lc = {fold_text(c).strip() for c in entry_countries if fold_text(c).strip()}
    if not ec or not lc:
        return None
    return bool(ec & lc)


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
