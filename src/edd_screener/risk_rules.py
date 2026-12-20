"""Reglas de clasificacion de noticias adversas con limites de palabra, exclusiones y coocurrencia."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from edd_screener.text_utils import clean_text, fold_text

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class ContextualRule:
    """Regla que exige coocurrencia con contexto de riesgo financiero/judicial."""

    term: str
    category: str
    severity: str
    required_context: tuple[str, ...]


# Exclusiones globales que indican ausencia de imputacion o uso no adverso.
EXCLUSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fine_benign", re.compile(r"(?<![a-z0-9])fine\s+(?:art|arts|wine|wines|dining|jewelry|jewellery|print|tuning|tune|details?|weather|line|lines)(?![a-z0-9])")),
    ("default_tech", re.compile(r"(?<![a-z0-9])(?:by\s+default|default\s+(?:setting|settings|value|values|password|passwords|option|options|config|configuration|browser|theme|mode|layout|font|printer))(?![a-z0-9])")),
    ("wanted_benign", re.compile(r"(?<![a-z0-9])(?:wanted\s+to|help\s+wanted|most\s+wanted\s+(?:list\s+of\s+gifts|recipes|products|toys|books)|wanted\s+for\s+nothing)(?![a-z0-9])")),
    ("cleared_es", re.compile(r"(?<![a-z0-9])(?:absuelt[oa]s?|exonerad[oa]s?|archivad[oa]\s+la\s+causa|sobreseimiento\s+libre|sin\s+indicios\s+de\s+delito)(?![a-z0-9])")),
    ("cleared_en", re.compile(r"(?<![a-z0-9])(?:acquitted|exonerated|charges\s+dropped|case\s+dismissed|cleared\s+of\s+(?:all\s+)?charges|no\s+wrongdoing\s+found)(?![a-z0-9])")),
)

# Reglas con alta precision directa (se eliminan 'compliance money', 'fine', 'default', 'wanted' sueltos).
RISK_RULES: list[tuple[str, str, list[str]]] = [
    ("terrorism_financing", "critical", [
        "terrorismo", "terrorista", "terroristas", "terrorist", "terrorists", "terrorism",
        "financiacion del terrorismo", "terrorist financing", "financiamiento del terrorismo",
        "estado islamico", "isis", "al qaeda", "al-qaeda", "grupo terrorista", "terrorist group",
    ]),
    ("money_laundering", "critical", [
        "blanqueo de capitales", "blanqueo de dinero", "blanqueo", "lavado de dinero",
        "lavado de activos", "money laundering", "money launderer", "laundered funds",
    ]),
    ("organized_crime", "critical", [
        "crimen organizado", "organized crime", "mafia", "mafias", "narcomenudeo",
        "narcotrafico", "narcotraficante", "drug trafficking", "trata de personas",
        "human trafficking", "contrabando", "smuggling", "extorsion", "extortion", "sicariato",
        "cartel de drogas", "drug cartel", "criminal organization", "organizacion criminal",
    ]),
    ("sanctions_violations", "critical", [
        "evasion de sanciones", "evasion de las sanciones", "sanctions evasion", "sanctions violations",
        "violacion de sanciones", "violaciones de sanciones", "quebrantamiento de sanciones",
        "ofac", "lista sdn", "sdn list", "sanciones internacionales", "sanciones de la ue",
        "sanciones de estados unidos", "embargo", "embargos", "export controls", "control de exportaciones",
        "bienes de doble uso", "dual-use", "financiacion de actividades prohibidas",
    ]),
    ("fraud", "high", [
        "fraude", "fraudes", "fraud", "frauds", "defraudacion", "estafa", "estafas", "scam", "scams",
        "ponzi", "esquema piramidal", "falsedad documental", "falsificacion documental",
        "falsificacion", "forgery", "fraudulento", "fraudulenta", "fraudulent", "defrauded",
        "robo de identidad", "identity theft", "phishing", "bank fraud", "fraude bancario",
    ]),
    ("corruption_bribery", "high", [
        "corrupcion", "corruption", "soborno", "sobornos", "bribe", "bribes", "bribery",
        "cohecho", "malversacion", "embezzlement", "peculado", "apropiacion indebida",
        "trafico de influencias", "influence peddling", "kickback", "kickbacks",
        "comisiones ilegales", "corrupto", "corrupta",
    ]),
    ("tax_crime", "high", [
        "evasion fiscal", "evasion de impuestos", "evasion tributaria", "delito fiscal",
        "delitos fiscales", "tax evasion", "fraude fiscal", "defraudacion tributaria", "vat fraud",
        "fraude al iva", "facturas falsas", "paraiso fiscal", "tax haven", "offshore leaks",
        "panama papers", "pandora papers", "dinero negro", "blanqueo fiscal",
    ]),
    ("market_abuse", "high", [
        "manipulacion de mercado", "market manipulation", "insider trading", "uso de informacion privilegiada",
        "abuso de mercado", "abuso de informacion privilegiada", "securities fraud", "fraude bursatil",
        "fraude contable", "accounting fraud", "contabilidad creativa", "creative accounting",
        "maquillaje contable", "stock manipulation",
    ]),
    ("cybercrime", "medium", [
        "ransomware", "ciberataque", "cyberattack", "cyber attack", "hackeo", "hacker",
        "robo de datos", "data breach", "filtracion de datos", "pirateria informatica",
        "malware", "ransomware attack", "denial of service", "ddos", "criptoestafa", "crypto scam",
    ]),
    ("regulatory_enforcement", "medium", [
        "multa", "multas", "multado", "multada", "sancion", "sanciones", "sancionado", "sancionada",
        "sancionador", "expediente sancionador", "fined", "penalty", "penalties",
        "sanctioned by", "regulatory action", "enforcement action", "medida cautelar",
        "suspension de actividad", "revocacion de licencia", "cnmv", "fca fine", "fca investigation",
        "sec charges", "sec sues", "sec fines", "department of justice", "doj investigation",
        "fiscalia anticorrupcion", "audiencia nacional", "monetary penalty",
    ]),
    ("insolvency", "medium", [
        "insolvencia", "insolvency", "insolvent", "concurso de acreedores", "concurso mercantil",
        "bankruptcy", "quiebra", "suspension de pagos", "liquidacion judicial",
        "administracion concursal", "debt restructuring", "reestructuracion de deuda",
        "impago", "desahucio", "embargo de bienes",
    ]),
    ("labor_human_rights", "medium", [
        "trabajo infantil", "child labor", "child labour", "trabajo forzoso", "trabajo forzado",
        "forced labor", "forced labour", "esclavitud", "slavery", "modern slavery",
        "discriminacion laboral", "acoso laboral", "acoso sexual",
        "human rights abuse", "abuso de derechos humanos", "accidente laboral", "despido improcedente",
    ]),
    ("environmental", "medium", [
        "contaminacion", "pollution", "vertido ilegal", "vertidos ilegales", "oil spill",
        "accidente medioambiental", "environmental damage", "dano ambiental", "danos ambientales",
        "delito ambiental", "delito medioambiental", "emisiones ilegales", "residuos peligrosos",
        "deforestacion", "deforestation", "incumplimiento ambiental",
    ]),
    ("investigation", "medium", [
        "investigacion judicial", "investigacion penal", "investigado", "investigada",
        "investigation", "criminal probe", "probe into", "indagatoria", "registro domiciliario",
        "allanamiento", "detenido", "detenida", "arrestado", "arrestada", "arrested",
        "condenado", "condenada", "convicted", "conviction", "sentencia condenatoria",
        "imputado", "imputada", "acusado", "acusada", "charged with", "indicted", "indictment",
        "fiscalia", "europol", "interpol", "orden de detencion", "arrest warrant",
        "fugitivo", "fugitive",
    ]),
    ("legal_accusations", "low", [
        "acusaciones", "accusations", "allegations", "alleged", "presunto", "presunta",
        "querella", "querellas", "demanda judicial", "demandas judiciales",
        "demandado", "demandada", "sued", "lawsuit", "lawsuits", "class action", "demanda colectiva",
        "criminal complaint", "civil lawsuit", "litigio", "litigation",
    ]),
    ("reputational", "low", [
        "escandalo", "scandal", "boicot", "boycott", "negligencia", "negligence",
        "mala praxis", "conflicto de intereses", "corrupcion empresarial",
        "crisis reputacional", "fraude alimentario", "publicidad enganosa", "greenwashing",
    ]),
]

# Terminos ambiguos: solo disparan alerta si coocurren con contexto financiero/judicial.
CONTEXTUAL_RULES: tuple[ContextualRule, ...] = (
    ContextualRule(
        term="fine",
        category="regulatory_enforcement",
        severity="medium",
        required_context=(
            "regulator", "regulatory", "court", "sec", "fca", "cnmv", "doj", "eur", "usd",
            "million", "imposed", "paid", "slapped", "penalty", "settlement", "aml", "compliance",
        ),
    ),
    ContextualRule(
        term="default",
        category="insolvency",
        severity="medium",
        required_context=(
            "debt", "bond", "bonds", "loan", "loans", "credit", "payment", "payments",
            "sovereign", "borrower", "lender", "covenant", "bankruptcy", "insolvency",
            "deuda", "bono", "credito", "impago", "prestamo",
        ),
    ),
    ContextualRule(
        term="wanted",
        category="investigation",
        severity="medium",
        required_context=(
            "police", "interpol", "europol", "fbi", "warrant", "arrest", "fugitive",
            "authorities", "court", "prosecutor", "extradition", "red notice",
            "policia", "fiscalia", "orden", "captura", "busqueda",
        ),
    ),
)

NEGATIVE_QUERY_TERMS: list[str] = [
    "fraude", "estafa", "corrupción", "soborno", "cohecho", "blanqueo de capitales",
    "lavado de dinero", "terrorismo", "sanciones", "sanción", "multa",
    "insolvencia", "quiebra", "evasión", "malversación", "ciberataque", "condena",
    "detención", "acusaciones", "escándalo", "contaminación", "narcotráfico",
    "contrabando", "crimen organizado", "trabajo infantil",
    "fraud", "scam", "corruption", "bribery", "money laundering", "sanctions",
    "convicted", "arrested", "lawsuit", "scandal", "pollution", "trafficking", "smuggling",
    "forced labor", "organized crime",
]


def _fold_with_map(text: str) -> tuple[str, list[int], list[int]]:
    folded_chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for idx, ch in enumerate(text):
        decomposed = unicodedata.normalize("NFKD", ch.lower())
        for part in decomposed:
            if unicodedata.combining(part):
                continue
            folded_chars.append(part)
            starts.append(idx)
            ends.append(idx + 1)
    return "".join(folded_chars), starts, ends


def _compile_risk_patterns() -> list[tuple[re.Pattern[str], str, str, str, int]]:
    compiled: list[tuple[re.Pattern[str], str, str, str, int]] = []
    seen: set[tuple[str, str]] = set()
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


def _compile_context_pattern(term: str) -> re.Pattern[str]:
    body = re.escape(term).replace(r"\ ", r"\s+")
    return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])")


RISK_PATTERNS = _compile_risk_patterns()
_CONTEXT_PATTERNS: list[tuple[re.Pattern[str], ContextualRule, tuple[re.Pattern[str], ...], int]] = [
    (
        re.compile(rf"(?<![a-z0-9]){re.escape(rule.term)}(?:s)?(?![a-z0-9])"),
        rule,
        tuple(_compile_context_pattern(ctx) for ctx in rule.required_context),
        len(RISK_RULES) + idx,
    )
    for idx, rule in enumerate(CONTEXTUAL_RULES)
]


def _has_exclusion(folded: str, prefix: str | None = None) -> bool:
    for name, pat in EXCLUSION_PATTERNS:
        if prefix is not None and not name.startswith(prefix):
            continue
        if pat.search(folded):
            return True
    return False


def classify_risk_text(text: str) -> list[dict[str, object]]:
    """Clasifica riesgo en texto ES/EN aplicando limites de palabra, exclusiones y coocurrencia."""
    joined = clean_text(text)
    if not joined:
        return []
    folded, starts, ends = _fold_with_map(joined)
    found: list[dict[str, object]] = []
    seen_kw: set[tuple[str, str]] = set()

    # Si el titular/texto indica absolucion o archivo expreso, no suprimir sanciones/delitos futuros
    # salvo que el propio texto no contenga condena/imputacion; se marca en metadatos.
    cleared_context = _has_exclusion(folded, "cleared_")

    for pattern, kw, category, severity, order in RISK_PATTERNS:
        match = pattern.search(folded)
        if not match:
            continue
        key = (kw, category)
        if key in seen_kw:
            continue
        if cleared_context and category in ("investigation", "legal_accusations"):
            continue
        seen_kw.add(key)
        start = starts[match.start()] if match.start() < len(starts) else 0
        end = ends[match.end() - 1] if match.end() > 0 and match.end() - 1 < len(ends) else start + len(kw)
        found.append({
            "keyword": kw,
            "category": category,
            "severity": severity,
            "order": order,
            "start": start,
            "end": max(end, start + 1),
        })

    for pat, rule, ctx_pats, order in _CONTEXT_PATTERNS:
        if rule.term == "fine" and _has_exclusion(folded, "fine_benign"):
            continue
        if rule.term == "default" and _has_exclusion(folded, "default_tech"):
            continue
        if rule.term == "wanted" and _has_exclusion(folded, "wanted_benign"):
            continue
        if cleared_context and rule.category == "investigation":
            continue
        match = pat.search(folded)
        if not match:
            continue
        if not any(cp.search(folded) for cp in ctx_pats):
            continue
        key = (rule.term, rule.category)
        if key in seen_kw:
            continue
        seen_kw.add(key)
        start = starts[match.start()] if match.start() < len(starts) else 0
        end = ends[match.end() - 1] if match.end() > 0 and match.end() - 1 < len(ends) else start + len(rule.term)
        found.append({
            "keyword": rule.term,
            "category": rule.category,
            "severity": rule.severity,
            "order": order,
            "start": start,
            "end": max(end, start + 1),
        })

    found.sort(key=lambda f: (SEVERITY_ORDER[str(f["severity"])], int(str(f["order"])), int(str(f["start"]))))
    return found
