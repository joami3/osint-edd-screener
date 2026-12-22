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


@dataclass(frozen=True)
class PatternRule:
    """Construccion con huecos o excepciones que no cabe en una lista de frases literales."""

    keyword: str
    category: str
    severity: str
    pattern: str


# Entre 0 y N palabras de la misma frase; admite cifras con separador ("1.200").
_GAP_WORD = r"[^\s.!?;]+(?:\.[^\s.!?;]+)*\s+"


# Exclusiones globales que indican ausencia de imputacion o uso no adverso.
EXCLUSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fine_benign", re.compile(r"(?<![a-z0-9])fine\s+(?:art|arts|wine|wines|dining|jewelry|jewellery|print|tuning|tune|details?|weather|line|lines)(?![a-z0-9])")),
    ("default_tech", re.compile(r"(?<![a-z0-9])(?:by\s+default|default\s+(?:setting|settings|value|values|password|passwords|option|options|config|configuration|browser|theme|mode|layout|font|printer))(?![a-z0-9])")),
    ("wanted_benign", re.compile(r"(?<![a-z0-9])(?:wanted\s+to|help\s+wanted|most\s+wanted\s+(?:list\s+of\s+gifts|recipes|products|toys|books))(?![a-z0-9])")),
    ("cleared_es", re.compile(r"(?<![a-z0-9])(?:absuelt[oa]s?|exonerad[oa]s?|archivad[oa]\s+la\s+causa|causa\s+archivada|archivo\s+de\s+la\s+causa|archivo\s+definitivo|sobreseimiento|absuelven?|archivan?\s+la\s+causa|sobreseen?|sin\s+indicios\s+de\s+delito)(?![a-z0-9])")),
    ("cleared_en", re.compile(
        r"(?<![a-z0-9])(?:acquit(?:s|ted)|exonerate[sd]|charges\s+dropped|case\s+dismissed|"
        r"cleared\s+of\s+(?:all\s+)?charges|no\s+wrongdoing\s+found|"
        # "Court clears X of fraud", pero no "clears way for acquisition of...".
        rf"clears\s+(?:(?!(?:way|path|hurdles?|backlog|sale|purchase|acquisition|merger|takeover|for|to)\s){_GAP_WORD}){{1,6}}?of|"
        # "drops fraud charges", pero no "refuses to drop charges", "drops some charges" ni
        # "drops CEO facing fraud charges": entre el verbo y "charges" solo cabe el tipo de cargo.
        r"(?<!to\s)(?:drop(?:s|ped)?|dismiss(?:es|ed))\s+(?:(?:all|the|any|remaining|criminal|civil|federal|"
        r"felony|fraud|wire|bank|tax|evasion|securities|bribery|corruption|money|laundering|conspiracy|"
        r"insider|trading)\s+){0,4}charges)"
        r"(?![a-z0-9])"
    )),
)

# Expresiones preventivas: un termino de riesgo contenido en ellas describe cumplimiento, no un hecho
# adverso. Se enumeran una a una; no se excluyen guiones en general para no ocultar "ex-mafia" o
# "narco-terrorista". La cola opcional cubre la formula legal completa ("prevencion del blanqueo de
# capitales y de la financiacion del terrorismo"), cuyo termino de riesgo excede la expresion corta.
_HYPHEN = r"[\s\-\u2010-\u2015]+"
_AML_TAIL = (
    r"(?:\s+de\s+(?:capitales|dinero|activos))?"
    r"(?:\s+y\s+(?:de\s+)?(?:la\s+)?financia(?:cion|miento)\s+del\s+terrorismo)?"
)
# "Blanqueo" en Espana, "lavado" en Latinoamerica (donde tambien se omite el articulo).
_LAUNDERING_ES = rf"(?:blanqueo|lavado){_AML_TAIL}"
PREVENTIVE_EXPRESSIONS: tuple[str, ...] = (
    rf"anti{_HYPHEN}money\s+laundering",
    rf"anti{_HYPHEN}fraud",
    rf"anti{_HYPHEN}corruption",
    rf"anti{_HYPHEN}bribery",
    rf"counter{_HYPHEN}terroris(?:t|m)(?:\s+financing)?",
    # "Fight fraud charges" es la defensa de un acusado, no una medida preventiva.
    r"(?:fight(?:s|ing)?|combat(?:s|t?ing)?)\s+(?:against\s+)?"
    r"(?:fraud|money\s+laundering|corruption|financial\s+crimes?)"
    r"(?!\s+(?:charges?|allegations?|accusations?|claims?|cases?|lawsuits?|suits?|convictions?|"
    r"indictments?|probes?|trials?|verdicts?|sentences?|extradition))",
    rf"prevencion\s+del?\s+{_LAUNDERING_ES}",
    rf"prevenir\s+(?:el\s+)?{_LAUNDERING_ES}",
    rf"lucha\s+contra\s+(?:el\s+)?{_LAUNDERING_ES}",
    r"lucha\s+contra\s+el\s+fraude",
    r"lucha\s+contra\s+la\s+corrupcion",
    r"politica\s+antiblanqueo",
)
_PREVENTIVE_RE = re.compile(rf"(?<![a-z0-9])(?:{'|'.join(PREVENTIVE_EXPRESSIONS)})(?![a-z0-9])")
# "Failed to combat money laundering" o "por no prevenir el blanqueo" son incumplimientos.
_FAILED_PREVENTION_RE = re.compile(
    r"(?<![a-z0-9])(?:(?:fail(?:s|ed|ing|ure)?|not\s+doing\s+enough)\s+to(?:\s+[a-z]+)?|no|sin)\s+$"
)

# Reglas con alta precision directa (se eliminan 'compliance money', 'fine', 'default', 'wanted' sueltos).
RISK_RULES: list[tuple[str, str, list[str]]] = [
    ("terrorism_financing", "critical", [
        "terrorismo", "terrorista", "terrorist", "terrorism",
        "financiacion del terrorismo", "terrorist financing", "financiamiento del terrorismo",
        "estado islamico", "isis", "al qaeda", "al-qaeda", "grupo terrorista", "grupos terroristas",
        "terrorist group",
    ]),
    ("money_laundering", "critical", [
        "blanqueo de capitales", "blanqueo de dinero", "blanqueo", "lavado de dinero",
        "lavado de activos", "money laundering", "money launderer", "laundered funds",
    ]),
    ("organized_crime", "critical", [
        "crimen organizado", "organized crime", "mafia", "narcomenudeo",
        "narcotrafico", "narcotraficante", "drug trafficking", "trata de personas",
        "human trafficking", "contrabando", "smuggling", "extorsion", "extortion", "sicariato",
        "cartel de drogas", "carteles de drogas", "drug cartel", "criminal organization",
        "organizacion criminal", "organizaciones criminales",
    ]),
    ("sanctions_violations", "critical", [
        "evasion de sanciones", "evasion de las sanciones", "sanctions evasion", "sanctions violations",
        "violacion de sanciones", "violaciones de sanciones", "quebrantamiento de sanciones",
        "sancionado por ofac", "designated by ofac", "ofac designates", "ofac designated", "listed by ofac",
        "infraccion de sanciones", "incumplimiento de sanciones",
        "lista sdn", "sdn list",
        "sancionado bajo sanciones internacionales", "sancionada bajo sanciones internacionales",
        "sujeto a sanciones internacionales", "sujeta a sanciones internacionales",
        # "embargo" suelto es casi siempre una traba judicial de bienes; "arms embargo", politica exterior.
        "violacion de embargo", "violacion del embargo", "violaciones del embargo", "incumplimiento del embargo",
        "elusion del embargo", "evasion del embargo",
        "embargo violation", "embargo evasion",
        "export control violation", "export control evasion", "illegal export",
        "violacion de control de exportaciones", "violacion del control de exportaciones",
        "violacion de controles de exportacion", "infraccion de control de exportaciones",
        "infraccion del control de exportaciones", "evasion de controles de exportacion",
        "evasion del control de exportaciones", "exportacion ilegal", "exportaciones ilegales",
        "exportacion ilegal de bienes de doble uso", "financiacion de actividades prohibidas",
    ]),
    ("fraud", "high", [
        "fraude", "fraud", "defraudacion", "estafa", "scam",
        "ponzi", "esquema piramidal", "esquemas piramidales", "falsedad documental", "falsificacion documental",
        "falsificacion", "forgery", "fraudulento", "fraudulenta", "fraudulent", "defrauded",
        "robo de identidad", "identity theft", "phishing", "bank fraud", "fraude bancario",
    ]),
    ("corruption_bribery", "high", [
        "corrupcion", "corruption", "soborno", "bribe", "bribery",
        "cohecho", "malversacion", "embezzlement", "peculado", "apropiacion indebida",
        "trafico de influencias", "influence peddling", "kickback",
        "comisiones ilegales", "corrupto", "corrupta",
    ]),
    ("tax_crime", "high", [
        "evasion fiscal", "evasion de impuestos", "evasion tributaria", "delito fiscal",
        "delitos fiscales", "tax evasion", "fraude fiscal", "defraudacion tributaria", "vat fraud",
        "fraude al iva", "facturas falsas", "paraiso fiscal", "paraisos fiscales", "tax haven", "offshore leaks",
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
        "embargo internacional", "embargo de la ue", "multa", "multado", "multada", "sancion", "sancionado", "sancionada",
        "sancionador", "expediente sancionador", "expedientes sancionadores",
        "fined", "penalty", "penalties",
        "sanctioned by", "regulatory action", "enforcement action", "medida cautelar", "medidas cautelares",
        "suspension de actividad", "revocacion de licencia",
        "sancion cnmv", "sanciones cnmv", "multa cnmv", "multas cnmv", "expediente cnmv", "expedientes cnmv",
        "cnmv multa", "cnmv sanciona", "cnmv advierte",
        "fca fine", "fca investigation", "sec charges", "sec sues", "sec fines",
        "doj charges", "doj settles", "doj investigation",
        "fiscalia anticorrupcion", "monetary penalty", "monetary penalties",
    ]),
    ("insolvency", "medium", [
        "insolvencia", "insolvency", "insolvent", "concurso de acreedores", "concurso mercantil",
        "bankruptcy", "quiebra", "suspension de pagos", "liquidacion judicial",
        "administracion concursal", "debt restructuring", "reestructuracion de deuda",
        "impago", "desahucio", "embargo de bienes", "embargos de bienes", "bienes embargados",
    ]),
    ("labor_human_rights", "medium", [
        "trabajo infantil", "child labor", "child labour", "trabajo forzoso", "trabajo forzado",
        "trabajos forzosos", "trabajos forzados",
        "forced labor", "forced labour", "esclavitud", "slavery", "modern slavery",
        "discriminacion laboral", "acoso laboral", "acoso sexual",
        "human rights abuse", "abuso de derechos humanos", "abusos de derechos humanos", "accidente laboral", "accidentes laborales",
    ]),
    ("labor_dispute", "low", [
        "despido improcedente", "despidos improcedentes",
    ]),
    ("environmental", "medium", [
        "contaminacion", "pollution", "vertido ilegal", "vertidos ilegales", "oil spill",
        "accidente medioambiental", "accidentes medioambientales", "environmental damage", "dano ambiental", "danos ambientales",
        "delito ambiental", "delitos ambientales", "delito medioambiental", "delitos medioambientales", "emisiones ilegales",
        "residuos peligrosos", "deforestacion", "deforestation", "incumplimiento ambiental",
    ]),
    ("investigation", "medium", [
        "investigacion judicial", "investigacion penal", "investigaciones judiciales", "investigaciones penales",
        "investigado", "investigada",
        "investigation", "criminal probe", "probe into", "indagatoria", "registro domiciliario", "registros domiciliarios",
        "allanamiento", "detenido", "detenida", "arrestado", "arrestada", "arrested",
        "condenado", "condenada", "convicted", "conviction", "sentencia condenatoria",
        "sentencias condenatorias",
        "imputado", "imputada", "acusado", "acusada", "charged with", "indicted", "indictment",
        "investigado por la fiscalia", "imputado por la audiencia nacional",
        "investigacion de la audiencia nacional",
        "europol", "interpol", "assets seized", "orden de detencion", "ordenes de detencion", "arrest warrant",
        "fugitivo", "fugitive",
    ]),
    ("legal_accusations", "low", [
        "acusaciones", "accusations", "allegations", "alleged", "presunto", "presunta",
        "querella", "demanda judicial", "demandas judiciales",
        "demandado", "demandada", "sued", "lawsuit", "class action", "demanda colectiva",
        "demandas colectivas",
        "criminal complaint", "civil lawsuit", "litigio", "litigation",
    ]),
    ("reputational", "low", [
        "escandalo", "scandal", "boicot", "boycott", "negligencia", "negligence",
        "mala praxis", "conflicto de intereses", "conflictos de intereses",
        "crisis reputacional", "fraude alimentario", "publicidad enganosa", "greenwashing",
    ]),
]

_SANCTIONING_ES = (
    r"(?:estados\s+unidos|ee\.?\s?uu\.?|eeuu|(?:la\s+)?(?:ue|union\s+europea|onu)|(?:el\s+)?reino\s+unido)"
)
# "US sanctions", "sanciones de Estados Unidos" o "OFAC sanctions guidance" son sobre todo noticias de
# politica exterior o de cumplimiento: aqui solo cuentan si hay una persona o entidad sancionada.
PATTERN_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        "ofac sanctions", "sanctions_violations", "critical",
        r"ofac\s+sanctions(?!\s+(?:advisor(?:y|ies)|compliance|guidance|laws?|lists?|polic(?:y|ies)|programs?|"
        r"regimes?|regulations?|relief|risks?|rules?|updates?|against|on|over)(?![a-z0-9]))",
    ),
    PatternRule(
        "us sanctions ... accused of", "sanctions_violations", "critical",
        rf"(?:us|u\.s\.|treasury)\s+sanctions\s+(?:(?!(?:on|against|over|after)\s){_GAP_WORD}){{1,6}}?(?:accused|suspected)\s+of",
    ),
    PatternRule(
        "sancionado por (estado u organismo)", "sanctions_violations", "critical",
        rf"sancionad[oa]s?\s+por\s+{_SANCTIONING_ES}",
    ),
    PatternRule(
        "sujeto a sanciones de (estado u organismo)", "sanctions_violations", "critical",
        rf"sujet[oa]s?\s+a\s+(?:las\s+)?sanciones\s+de\s+{_SANCTIONING_ES}",
    ),
    PatternRule(
        "eludir/violar el embargo", "sanctions_violations", "critical",
        r"(?:elud(?:e|en|io|ieron|id[oa]s?|ir)|evad(?:e|en|io|ieron|id[oa]s?|ir)|"
        r"viol(?:a|an|o|aron|ad[oa]s?|ar)|incumpl(?:e|en|io|ieron|id[oa]s?|ir)|"
        r"quebrant(?:a|an|o|aron|ad[oa]s?|ar))\s+(?:(?:el|los|un|unos|este|dicho)\s+)?embargos?",
    ),
    # Titular en voz activa. Solo plural impersonal: "embarga" y "embargar" abundan en articulos divulgativos.
    PatternRule(
        "embargan ... bienes", "insolvency", "medium",
        r"(?<!te\s)(?<!me\s)(?<!le\s)(?<!les\s)(?<!nos\s)(?<!si\s)(?<!como\s)(?<!cuando\s)"
        rf"embarga(?:n|ron)\s+(?:(?!(?:tus?|sus?\s+propios|que)\s){_GAP_WORD}){{0,8}}?bienes",
    ),
)

# Terminos ambiguos: solo disparan alerta si coocurren con contexto financiero/judicial.
CONTEXTUAL_RULES: tuple[ContextualRule, ...] = (
    ContextualRule(
        term="fine",
        category="regulatory_enforcement",
        severity="medium",
        required_context=(
            "regulator", "regulatory", "court", "sec", "fca", "cnmv", "doj",
            "imposed", "paid", "slapped", "penalty", "settlement", "million",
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

# Alternancia ES/EN por prioridad: build_negative_query recorta la lista a ~500 caracteres y el tramo
# conservado debe cubrir ambos idiomas.
NEGATIVE_QUERY_TERMS: list[str] = [
    "fraude", "estafa", "fraud", "scam", "corrupción", "corruption",
    "blanqueo de capitales", "money laundering", "soborno", "bribery", "sanciones", "sanctions",
    "condena", "convicted", "detención", "arrested", "terrorismo", "trafficking",
    "insolvencia", "lawsuit", "multa", "smuggling", "quiebra", "bankruptcy",
    "crimen organizado", "organized crime", "trabajo infantil", "forced labor",
    "contaminación", "pollution", "escándalo", "scandal",
    "lavado de dinero", "sanción", "cohecho", "malversación", "evasión", "ciberataque",
    "narcotráfico", "contrabando", "acusaciones",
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


# Terminos de una palabra que no admiten plural (siglas y nombres propios).
_NO_PLURAL_TERMS = frozenset({"isis", "ddos", "europol", "interpol"})

# Ultima palabra de frases nominales inglesas con plural regular. El resto de frases se compila tal
# cual: las verbales ("sec sues", "charged with") no tienen plural y las espanolas pluralizan tambien
# el nucleo ("delitos ambientales"), por lo que sus plurales se listan de forma explicita.
_PLURAL_PHRASE_ENDINGS = frozenset({
    "abuse", "action", "attack", "breach", "cartel", "complaint", "fine", "group", "haven",
    "export", "investigation", "launderer", "lawsuit", "organization", "probe", "scam", "spill", "violation",
    "warrant",
})


def _plural_suffix(folded: str) -> str:
    words = folded.split()
    if len(words) == 1:
        allowed = folded.isalpha() and folded not in _NO_PLURAL_TERMS
    else:
        allowed = words[-1] in _PLURAL_PHRASE_ENDINGS
    return "(?:s|es)?" if allowed else ""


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
            pattern = re.compile(rf"(?<![a-z0-9]){body}{_plural_suffix(folded)}(?![a-z0-9])")
            compiled.append((pattern, folded, category, severity, order))
    category_order = {category: order for order, (category, _, _) in enumerate(RISK_RULES)}
    for rule in PATTERN_RULES:
        pattern = re.compile(rf"(?<![a-z0-9])(?:{rule.pattern})(?![a-z0-9])")
        compiled.append((pattern, rule.keyword, rule.category, rule.severity, category_order[rule.category]))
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


# Ventana de coocurrencia (caracteres a cada lado) para CONTEXTUAL_RULES.
CONTEXT_WINDOW_CHARS = 80

# Limites de clausula: puntuacion de frase y conectores adversativos. Sin los conectores,
# "absuelto de fraude pero condenado por blanqueo" ocultaria la condena.
_CLAUSE_BOUNDARY_RE = re.compile(
    r"[.!?;]|(?<![a-z0-9])(?:pero|sino|aunque|mientras|sin\s+embargo|no\s+obstante|"
    r"but|although|while|whereas|however)(?![a-z0-9])"
)
# Indicios de que la absolucion/archivo no es firme o convive con una condena: no se suprime nada.
_NOT_CLEARED_RE = re.compile(
    r"(?<![a-z0-9])(?:condenad[oa]s?|condenan?|condeno|(?<!no\s)culpables?|convict(?:s|ed)|(?<!not\s)guilty|"
    r"anul(?:a|an|ado|ada|o)|revoc(?:a|an|ado|ada|o)|rechaz(?:a|an|ado|ada|o)|den(?:iega|iegan|egado|egada|ego)|"
    r"recurr(?:e|en|ido|ida|io|ira)|reabr(?:e|en|io|ira)|reapertura|"
    r"overturn(?:s|ed)?|(?<!court\sof\s)appeal(?:s|ed)?(?!\s+court)|revers(?:es|ed)|reopen(?:s|ed)?|"
    r"no\s+(?:fue|ha\s+sido|sera)\s+(?:absuelt|exonerad)[oa]s?|not\s+(?:acquitted|exonerated))(?![a-z0-9])"
)


def _within_any(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(s <= start and end <= e for s, e in spans)


def _cleared_in_clause(folded: str, start: int, end: int) -> bool:
    """True si la clausula del match contiene una absolucion o archivo.

    El limite es la frase completa: una ventana fija de +-100 caracteres que cruzase el punto
    ocultaria "Absuelto en 2019 por delito fiscal. Ahora investigado por fraude.".
    """
    clause_start, clause_end = 0, len(folded)
    for boundary in _CLAUSE_BOUNDARY_RE.finditer(folded):
        if boundary.end() <= start:
            clause_start = boundary.end()
        elif boundary.start() >= end:
            clause_end = boundary.start()
            break
    clause = folded[clause_start:clause_end]
    return _has_exclusion(clause, "cleared_") and not _NOT_CLEARED_RE.search(clause)


def classify_risk_text(
    text: str,
    *,
    apply_preventive: bool = True,
    apply_context_window: bool = True,
    apply_cleared: bool = True,
) -> list[dict[str, object]]:
    """Clasifica riesgo en texto ES/EN aplicando limites de palabra, exclusiones y coocurrencia.

    Los tres parametros existen solo para estudios de ablacion (`benchmark/run_ablation.py`):
    - apply_preventive: descarta terminos contenidos en una expresion preventiva.
    - apply_context_window: exige el contexto a +-80 caracteres; si es False, en todo el texto.
    - apply_cleared: descarta los terminos cuya clausula recoge una absolucion o archivo.
    """
    # Sin recorte: un limite aqui ocultaria terminos de riesgo al final del extracto.
    joined = clean_text(text, max_chars=0)
    if not joined:
        return []
    folded, starts, ends = _fold_with_map(joined)
    preventive = [
        m.span() for m in _PREVENTIVE_RE.finditer(folded)
        if not _FAILED_PREVENTION_RE.search(folded, 0, m.start())
    ] if apply_preventive else []
    found: list[dict[str, object]] = []

    def add_hit(keyword: str, category: str, severity: str, order: int, match: re.Match[str]) -> None:
        found.append({
            "keyword": keyword,
            "category": category,
            "severity": severity,
            "order": order,
            "start": starts[match.start()],
            "end": ends[match.end() - 1],
        })

    # Se conserva la primera aparicion no excluida de cada termino. Las absoluciones se evaluan por
    # clausula y suprimen sus terminos (incluidos los delitos) sin dejar rastro en la salida.
    for pattern, kw, category, severity, order in RISK_PATTERNS:
        for match in pattern.finditer(folded):
            if _within_any(preventive, match.start(), match.end()):
                continue
            if apply_cleared and _cleared_in_clause(folded, match.start(), match.end()):
                continue
            add_hit(kw, category, severity, order, match)
            break

    for pat, rule, ctx_pats, order in _CONTEXT_PATTERNS:
        if rule.term == "fine" and _has_exclusion(folded, "fine_benign"):
            continue
        if rule.term == "default" and _has_exclusion(folded, "default_tech"):
            continue
        if rule.term == "wanted" and _has_exclusion(folded, "wanted_benign"):
            continue
        context_spans = [m.span() for cp in ctx_pats for m in cp.finditer(folded)]
        for match in pat.finditer(folded):
            window = (0, len(folded))
            if apply_context_window:
                window = (match.start() - CONTEXT_WINDOW_CHARS, match.end() + CONTEXT_WINDOW_CHARS)
            if not any(_within_any([window], s, e) for s, e in context_spans):
                continue
            if apply_cleared and _cleared_in_clause(folded, match.start(), match.end()):
                continue
            add_hit(rule.term, rule.category, rule.severity, order, match)
            break

    found.sort(key=lambda f: (SEVERITY_ORDER[str(f["severity"])], int(str(f["order"])), int(str(f["start"]))))
    return found
