"""Atribucion por proximidad: relacion entre una alerta de prensa y la entidad cribada.

Heuristica lexica local, sin red ni modelos. Orienta el orden de revision; no confirma ni descarta
hallazgos y ningun nivel modifica la puntuacion.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Sequence

from edd_screener.text_utils import fold_text

DIRECT = "direct"
AMBIGUOUS = "ambiguous"
ARTICLE_LEVEL = "article_level"
ATTRIBUTION_LEVELS: tuple[str, ...] = (DIRECT, AMBIGUOUS, ARTICLE_LEVEL)

MIN_ALIAS_CHARS = 3

# Conectores con complemento: lo que sigue es el tercero. Si lo que sigue es la propia entidad
# ("Banco X rescinde contrato con <entidad>"), el tercero es otro y no cuentan como indicio.
_OBJECT_CUES: tuple[str, ...] = (
    "rescinde contrato con", "rescinde el contrato con", "rescindio contrato con", "rescindio el contrato con",
    "rompe con", "demando a", "demanda a", "denuncio a", "denuncia a",
    "terminates contract with", "terminated contract with", "sues",
)
# Sustantivos de relacion: alguien vinculado a la entidad puede ser el infractor, o ella la victima.
_ROLE_CUES: tuple[str, ...] = (
    "proveedor", "proveedora", "proveedores", "cliente", "clientes", "socio", "socia", "socios",
    "victima", "victimas", "exempleado", "exempleada", "exempleados", "ex empleado",
    "supplier", "suppliers", "vendor", "vendors", "third party", "third parties",
    "former employee", "former employees", "victim", "victims",
)


def _phrase_pattern(phrase: str) -> str:
    return r"[^a-z0-9]{1,3}".join(re.escape(tok) for tok in re.findall(r"[a-z0-9]+", phrase))


def _cue_regex(cues: Sequence[str]) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z0-9])(?:{'|'.join(_phrase_pattern(c) for c in cues)})(?![a-z0-9])")


_OBJECT_CUE_RE = _cue_regex(_OBJECT_CUES)
_ROLE_CUE_RE = _cue_regex(_ROLE_CUES)
_ONLY_ARTICLE_RE = re.compile(r"\s*(?:(?:el|la|los|las|the)\s+)?")

# Punto final de frase, salvo tras inicial o sigla ("S.A.", "J. Perez") o abreviatura societaria.
# Ante la duda las frases se unen, lo que tiende a "direct": el error va hacia mas revision.
_SENTENCE_END_RE = re.compile(
    r"[!?;]|(?<![^a-z0-9][a-z])(?<!^[a-z])(?<!\binc)(?<!\bltd)(?<!\bcorp)(?<!\bco)\.(?=\s|$)"
)


def _fold_with_starts(text: str) -> tuple[str, list[int]]:
    folded: list[str] = []
    starts: list[int] = []
    for idx, char in enumerate(text):
        for part in fold_text(char):
            folded.append(part)
            starts.append(idx)
    return "".join(folded), starts


def _sentence_bounds(folded: str, start: int, end: int) -> tuple[int, int]:
    low, high = 0, len(folded)
    for boundary in _SENTENCE_END_RE.finditer(folded):
        if boundary.end() <= start:
            low = boundary.end()
        elif boundary.start() >= end:
            high = boundary.start()
            break
    return low, high


def _gap(span: tuple[int, int], start: int, end: int) -> int:
    if span[1] <= start:
        return start - span[1]
    if span[0] >= end:
        return span[0] - end
    return 0


def _third_party_cue(region: str, offset: int, alias_span: tuple[int, int]) -> str | None:
    alias_start, alias_end = alias_span
    for pattern in (_OBJECT_CUE_RE, _ROLE_CUE_RE):
        for cue in pattern.finditer(region):
            cue_start, cue_end = cue.start() + offset, cue.end() + offset
            if cue_start < alias_end and alias_start < cue_end:
                continue  # la palabra forma parte del nombre de la entidad
            if pattern is _OBJECT_CUE_RE and cue_end <= alias_start:
                between = region[cue.end():alias_start - offset]
                if _ONLY_ARTICLE_RE.fullmatch(between):
                    continue
            return cue.group(0)
    return None


def _result(
    level: str, alias: str | None = None, same_sentence: bool = False,
    distance: int | None = None, cue: str | None = None,
) -> dict[str, object]:
    return {
        "level": level,
        "matched_alias": alias,
        "same_sentence": same_sentence,
        "distance_chars": distance,
        "third_party_cue": cue,
    }


def classify_attribution(
    text: str,
    entity_names: Sequence[str],
    alert_start: int,
    alert_end: int,
    *,
    window_chars: int = 120,
) -> dict[str, object]:
    """Clasifica la cercania entre la alerta `text[alert_start:alert_end]` y la entidad.

    - `direct`: alias en la misma frase, a `window_chars` o menos y sin indicio de tercero.
    - `ambiguous`: alias en la frase o en la ventana, pero con indicio de tercero, en otra frase o lejos.
    - `article_level`: alias ausente de la frase y de la ventana, o alerta no localizable en el texto.
    """
    if not text or alert_start >= alert_end or alert_end <= 0 or alert_start >= len(text):
        return _result(ARTICLE_LEVEL)
    folded, starts = _fold_with_starts(text)
    start = bisect_left(starts, max(0, alert_start))
    end = max(start, bisect_left(starts, min(alert_end, len(text))))
    low, high = _sentence_bounds(folded, start, end)

    best: tuple[bool, int, int] | None = None
    best_alias = ""
    best_span = (0, 0)
    for name in entity_names:
        normalized = "".join(re.findall(r"[a-z0-9]+", fold_text(name)))
        if len(normalized) < MIN_ALIAS_CHARS:
            continue
        alias_re = re.compile(rf"(?<![a-z0-9]){_phrase_pattern(fold_text(name))}(?![a-z0-9])")
        for match in alias_re.finditer(folded):
            span = match.span()
            outside = not (low <= span[0] and span[1] <= high)
            rank = (outside, _gap(span, start, end), -len(normalized))
            if best is None or rank < best:
                best, best_alias, best_span = rank, name, span
    if best is None:
        return _result(ARTICLE_LEVEL)

    same_sentence, distance = not best[0], best[1]
    near = distance <= window_chars
    if not same_sentence and not near:
        return _result(ARTICLE_LEVEL, best_alias, same_sentence, distance)
    region_low, region_high = min(low, best_span[0]), max(high, best_span[1])
    cue = _third_party_cue(folded[region_low:region_high], region_low, best_span)
    level = DIRECT if same_sentence and near and cue is None else AMBIGUOUS
    return _result(level, best_alias, same_sentence, distance, cue)
