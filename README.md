# osint-edd-screener

[![CI](https://github.com/joami3/osint-edd-screener/actions/workflows/ci.yml/badge.svg)](https://github.com/joami3/osint-edd-screener/actions/workflows/ci.yml)

> **In English:** a local, deterministic CLI that screens companies and related people against official sanctions lists (OFAC, UN, UK, EU), adverse media and corporate registries.
> It is fail-closed: if a source is down or truncated, the result is "undetermined" (exit code 20), never "clean".
> Every run records source hashes and can be replayed offline. It supports human review and makes no automated decisions (GDPR art. 22).

Extracto de una corrida real del 2026-12-22 sobre Bank Melli Iran, una entidad que figura en listas oficiales ([resumen completo](examples/02_known_enforcement/resumen.md)):

> - **Veredicto:** revisar — nivel crítico, 100.0/100
> - **Hits duros:** 3; otras coincidencias en listas por revisar: 7
> - **Fuentes degradadas o incompletas:** gdelt (unavailable)
>
> | Fuente | Entrada | Referencia | Coincidencia | Similitud |
> |---|---|---|---|---:|
> | eu_fsf | Bank Melli Iran | EU.13719.21 | exact | 100.0 |
> | ofac_sdn | BANK MELLI IRAN | 25578 | exact | 100.0 |
> | uk_ofsi | Bank Melli (alias: Bank Melli Iran) | INU0300 | exact | 100.0 |

GDELT, la fuente de noticias, no respondió ese día: el informe lo declara y el proceso termina con código `20` aunque el resto de fuentes funcionara.

Herramienta local de cribado OSINT y *Enhanced Due Diligence* (EDD) para sociedades, accionistas, directivos y entidades relacionadas. Consulta fuentes públicas y abiertas (listas oficiales de sanciones, watchlists, medios adversos, registros GLEIF/VIES, listas locales de jurisdicciones/debarment/supervisores y huella digital opcional), genera un informe estructurado y deja trazabilidad auditable de fuentes, estados y snapshots.

Los resultados son **indicios para revisión humana**: una coincidencia por nombre no confirma identidad y la ausencia de resultados no equivale a ausencia de riesgo. No constituye asesoramiento legal ni toma decisiones automatizadas sobre personas (RGPD art. 22).

Versión 2.1.0 ([cambios](CHANGELOG.md)). Documentación: [puntuación](docs/scoring_methodology.md) · [estado de las fuentes](docs/sources_status.md) · [seguridad](SECURITY.md) · [ejemplos](examples/README.md) · [benchmarks](benchmark/README.md).

## 1. Qué hace

- Extrae o acepta entidades (sociedades y personas) desde un `analysis_bundle.json`, una ficha JSON standalone (`name`, `nombre` o `razon_social`), un JSON `--entities`, `--company` o documentación procesada por el pipeline KYB opcional.
- Consulta listas oficiales de sanciones: OFAC SDN (con ALT/ADD), UN Consolidated List, UK OFSI Consolidated List y EU Consolidated Financial Sanctions List.
- Consulta fuentes opcionales/configurables: OpenSanctions (API key), listas locales CSV/TSV/JSON, noticias (GDELT, NewsAPI opcional, RSS de Google/Bing News bajo flag y feeds RSS/Atom personalizados), registro GLEIF (LEI) y VIES (VAT intracomunitario), jurisdicciones de riesgo (FATF, EU AML, EU tax), debarment (US CSL, World Bank, EU EDES) y supervisores (CNMV, FCA) mediante ficheros locales con SHA-256 opcional.
- Comprobaciones opcionales de huella digital (`--enable-footprint` o configuración): RDAP, DNS-over-HTTPS (MX/NS/DMARC) y Certificate Transparency (crt.sh).
- Puntúa el riesgo por entidad y globalmente, clasifica medios adversos con reglas locales ES/EN y exporta:
  - `edd_report.json`: informe estructurado.
  - `edd_report.md`: informe legible para analistas, encabezado por una ficha ejecutiva con veredicto (`limpio`, `revisar` o `indeterminado`), hits duros, alertas de prensa por atribución, fuentes degradadas y verificaciones pendientes.
  - `edd_findings.csv`: hallazgos tabulares.
  - `run_manifest.json` y `edd_manifest.json`: manifiestos con hashes, versiones, commit, opciones, estados de fuentes y código de salida.
  - Caché HTTP local (por defecto `<output>/cache`, o la ruta indicada con `--cache-dir`).

## 2. Arquitectura

- `kyb_edd.py`: CLI y orquestador principal (carga de configuración, preparación de entidades, parsers de fuentes, matching, scoring, generación de informes y manifiestos).
- `src/edd_screener/`: paquete con módulos reutilizables:
  - `http_client.py`: cliente HTTP con caché condicional (ETag/If-Modified-Since), límites de tamaño, reintentos, modo offline y SHA-256.
  - `validation.py`: validación estricta de XML/CSV externos y detección de páginas HTML de error.
  - `matching.py`, `identifiers.py`, `countries.py`, `risk_rules.py`, `text_utils.py`, `models.py`: normalización, identificadores, países, reglas de riesgo, modelos y utilidades de saneamiento/hashing.
  - `attribution.py`: cercanía entre una alerta de prensa y la entidad (`direct`, `ambiguous`, `article_level`). Orienta la revisión; no cambia la puntuación.
  - `manifest.py`: construcción de `run_manifest.json`.
  - `sources/`: adaptadores de `jurisdictions`, `debarment`, `supervisors` y `footprint`.
- `scripts/replay_from_manifest.py`: verifica y repite una corrida sin red.
- `benchmark/`: benchmarks de nombres y prensa. `examples/`: corridas de referencia.
- `test_*.py`: tests, sin red.
- `config.example.json`: ejemplo de configuración para uso real.

## 3. Instalación y quickstart

Requisitos declarados en `pyproject.toml`: Python `>=3.11` y dependencias `requests>=2.31,<3.0` y `defusedxml>=0.7,<1.0` (las mismas de `requirements.txt`).

```bash
python -m pip install -r requirements.txt
```

Para instalar el comando `osint-edd`, equivalente a `python kyb_edd.py`:

```bash
python -m pip install .
```

Para desarrollo (incluye `pytest`, `ruff` y `mypy`):

```bash
python -m pip install -e ".[dev]"
```

Ejemplo de ficha JSON standalone (`ficha.json`):

```json
{
  "nombre": "Sociedad Ejemplo S.L.",
  "country": "ES",
  "domains": ["example.com"],
  "incorporation_date": "2020-01-01"
}
```

`country` admite el código ISO (`ES`) o el nombre en español o inglés (`España`, `Spain`). Si no se reconoce, el informe lo avisa y no compara la jurisdicción.

Quickstart usando `config.example.json`:

```bash
python kyb_edd.py --input ficha.json --config config.example.json --output edd_out
```

También puede indicarse solo una sociedad con `--company "Sociedad Ejemplo S.L."` o consultar todas las opciones con:

```bash
python kyb_edd.py --help
```

**Importante sobre `min_records`:** `DEFAULT_CONFIG["min_records"]` usa `1` para todos los umbrales (`ofac_sdn`, `un_sc`, `uk_ofsi`, `eu_fsf`), pensado para smoke tests y tests unitarios. En uso real deben configurarse umbrales como los de `config.example.json` (`5000`, `500`, `1000`, `1000`) acordes a las listas vigentes; de lo contrario la comprobación de mínimos no detectará listas truncadas.

Las claves API opcionales pueden definirse en configuración o por variables de entorno (`KYB_EDD_OPENSANCTIONS_KEY`/`OPENSANCTIONS_API_KEY`, `KYB_EDD_NEWSAPI_KEY`/`NEWSAPI_KEY`). US CSL no usa clave: requiere el fichero completo en `us_csl_file`, y una clave sin fichero se trata como [falta de cobertura](docs/sources_status.md). El contacto para el User-Agent puede indicarse con `--contact` o `KYB_EDD_CONTACT`.

## 4. Política fail-closed y códigos de salida

- **Cobertura de watchlists:** se exige que **todas** las listas oficiales de sanciones/watchlist habilitadas respondan en estado `ok`. Si una fuente falla, queda por debajo del mínimo (`incomplete`) o queda parcial, la cobertura no es completa.
- **Cobertura de noticias:** requiere al menos una fuente de noticias en estado `ok` o `partial`.
- **Cobertura global:** `screening_complete` exige cobertura de watchlists y noticias y que no existan fuentes en `degraded`, `partial`, `incomplete` o `unavailable`. Si la cobertura es incompleta y la puntuación global es `< 40`, el nivel global se marca como `indeterminado`.
- **Fuentes `partial`:** se conservan los datos parciales disponibles, pero la fuente se registra en `degraded_sources`; esto invalida `screening_complete` y provoca salida `20` (fail-closed).
- **Noticias `unclassified`:** los resultados sin palabra clave local se conservan con categoría `unclassified`, severidad `low` y `requires_human_review: true`; no se descartan silenciosamente.
- **Ausencia de resultados:** nunca se interpreta como ausencia de riesgo cuando la cobertura es incompleta.
- **Fuentes desactivadas a propósito:** con `--no-news`, `--no-watchlists` o su equivalente en la configuración, la cobertura es incompleta. Si la puntuación es `< 40`, el nivel es `indeterminado` y el código es `20`. Hasta la 2.0.0 podía ser `0`.

Códigos de salida implementados (`src/edd_screener/__init__.py` y `compute_exit_code`):

| Código | Significado |
| --- | --- |
| `0` | Cobertura completa, sin alertas ni fuentes degradadas. |
| `1` | Error inesperado. |
| `2` | Error de CLI, entrada o configuración. |
| `10` | Alertas para revisión humana (`alert_count > 0`, `hard_hits_count > 0` o puntuación global `>= 20`). |
| `20` | Fuente degradada/incompleta/parcial/no disponible, o nivel `indeterminado` (fail-closed). Tiene prioridad sobre `10`. |

## 5. Seguridad y trazabilidad

- **XML externo con `defusedxml` obligatorio:** `parse_xml_strict` rechaza `DOCTYPE`/`ENTITY`, aplica límites de tamaño y detecta respuestas HTML de error; hay validadores estructurales específicos para UN SC, EU FSF, OFAC SDN y UK OFSI.
- **Saneamiento CSV:** validación estructural de cabeceras/columnas de OFAC SDN y UK OFSI, y neutralización de inyección de fórmulas en la exportación `edd_findings.csv` (`sanitize_csv_cell` para celdas que empiezan por `=`, `+`, `-`, `@`, tabulador o CR).
- **Caché HTTP verificable:** contenido comprimido en `.bin.gz` con metadatos `.json`; se valida el SHA-256 del contenido al leer la caché, se usan ETag/If-Modified-Since para peticiones condicionales, escritura atómica de ficheros y modo `--offline` sin red. Los parámetros de consulta sensibles conocidos (`api_key`, `apikey`, `access_key`, `secret`, `subscription-key`) se excluyen de la URL persistida.
- **Manifiestos reproducibles:** `run_manifest.json` y `edd_manifest.json` incluyen versiones de herramienta/reglas/parser, código de salida, opciones, estado y `snapshot_sha256`/`snapshot_date` de fuentes, y hashes SHA-256 de los ficheros generados.
- **Repetición sin red:** `scripts/replay_from_manifest.py` contrasta la caché y las entradas con los hashes del manifiesto, relanza la corrida con `--offline` y la fecha original, y compara el resultado. Sale con `20` si falta algo, un hash no coincide o el resultado difiere. La caché se sobrescribe al caducar: para repetir una corrida más adelante, archive su carpeta de caché junto al informe.

  ```bash
  python scripts/replay_from_manifest.py --manifest edd_out/run_manifest.json --output-dir edd_replay
  ```

- **Fuentes locales con integridad opcional:** los adaptadores de jurisdicciones, debarment y supervisores aceptan `expected_sha256` para verificar el fichero local antes de cargarlo.
- **Privacidad y aviso legal:** los informes incluyen aviso de RGPD art. 22 y revisión humana obligatoria. La caché local contiene términos de búsqueda y respuestas (posible PII): debe protegerse con control de acceso y someterse a minimización y plazos de retención.

## 6. Tests y limitaciones conocidas

Ejecutar la suite desde la raíz:

```bash
python -m pytest -q
```

Compilación básica:

```bash
python -m py_compile kyb_edd.py src/edd_screener/risk_rules.py
```

Lint, tipos y benchmarks:

```bash
ruff check .
mypy
python benchmark/run_benchmark.py
python benchmark/run_name_benchmark.py
```

`run_benchmark.py` y `run_name_benchmark.py` usan casos inventados: sus cifras sirven para detectar regresiones, no para estimar el rendimiento real. Con 76 titulares reales (38 ES, 38 EN), la clasificación de prensa dio:

| Medición | F1 | FPR | Recall ES | Recall EN |
|---|---:|---:|---:|---:|
| Sin exclusiones (`v0_raw`), antes de ajustar | 0,784 | 0,262 | 0,941 | 0,765 |
| Reglas completas (`v3_full`), antes de ajustar | 0,853 | 0,119 | 0,941 | 0,765 |
| `v3_full` después de ajustar, ***in-sample*** | 0,958 | 0,071 | 1,000 | 1,000 |

La última fila se mide sobre los mismos titulares que motivaron el ajuste: **no es una estimación fuera de muestra**. La referencia prudente es la segunda. El corpus no se publica porque asocia a personas reales con delitos; el [detalle](benchmark/README.md) explica los límites y cómo medir con un lote propio.

Limitaciones conocidas:

- `kyb_preprocess` y `kyb_analysis` son módulos externos y **no forman parte de este repositorio**. Solo hacen falta para procesar documentos en bruto (PDF, DOCX, XLSX, CSV, TXT, MD); sin ellos deben aportarse `analysis_bundle.json`, ficha JSON, `--entities` o `--company`. Los tests que requieren esos módulos se omiten si no están instalados.
- Las coincidencias por nombre pueden ser homónimos; la identidad debe verificarse documentalmente por un analista.
- GLEIF depende de LEI disponibles y VIES de identificadores fiscales UE; los registros oficiales pueden estar desactualizados o no cubrir todas las jurisdicciones.
- Las fuentes de noticias y listas pueden cambiar sus condiciones de uso; revise la configuración y los términos vigentes antes de usar cada fuente.
- La caché local y las salidas pueden contener PII; aplique control de acceso, minimización y política de retención.
- La herramienta no sustituye el juicio del analista ni constituye asesoramiento legal.

## Qué NO resuelve esta herramienta (y por qué)

- **No confirma identidades.** Compara nombres e identificadores publicados; distinguir a dos homónimos exige documentos que la herramienta no tiene.
- **No decide.** Un veredicto `limpio` significa que las fuentes activas respondieron y no hubo alertas, no que la entidad esté libre de riesgo.
- **No cubre PEP sin OpenSanctions o una lista propia.** Ninguna de las listas oficiales incluidas es una lista PEP.
- **No entiende el texto de las noticias.** Clasifica titular y entradilla con reglas léxicas en español e inglés. No lee el artículo, no resuelve ironía ni negaciones complejas, y otros idiomas quedan sin clasificar.
- **No resuelve todos los nombres.** Reconoce transliteraciones leves, iniciales, abreviaturas y compuestos, pero no acrónimos puros (`BAF`), apodos ni nombres traducidos. Si de tres palabras coinciden dos y la tercera contradice (`Marta López García` / `Marta López Garrido`), no avisa: evita ruido a costa de perder algún error de registro. Además, el índice de listas solo recupera entradas que comparten al menos una palabra exacta: si la transliteración cambia todas las palabras del nombre, la entrada no llega a compararse. Aporte alias en la ficha.
- **No averigua la titularidad real.** Criba las entidades que se le dan; no descubre la estructura societaria.
- **No hace seguimiento continuo.** Cada corrida es una foto de las fuentes en su fecha.

## Post-mortem v2.0 -> v2.1

La versión 2.0.0 pasaba sus tests, pero la revisión encontró problemas que los tests no miraban:

- **Alertas críticas por textos de cumplimiento.** `anti-money laundering`, `prevención del blanqueo` o la mera mención de la OFAC disparaban alertas. Ahora hacen falta expresiones adversas y se excluyen las preventivas.
- **Contexto demasiado amplio.** `fine` contaba como multa si en cualquier parte del texto aparecía `EUR` o `compliance`. Ahora el contexto debe estar cerca.
- **Absoluciones mal acotadas.** Una absolución suprimía acusaciones de todo el texto, pero no el propio delito del que se absolvía. Ahora se evalúa por cláusula, y una condena o un recurso en esa cláusula anulan la supresión.
- **Alertas perdidas.** El texto se cortaba a 500 caracteres antes de clasificarlo.
- **Nivel engañoso.** Con una fuente no oficial degradada, el nivel global podía aparecer como `bajo` en lugar de `indeterminado`.
- **Cobertura aparente.** Con clave de API, US CSL cargaba 50 registros y figuraba como `ok`. Desactivar fuentes podía terminar en código `0`. Ambos casos dan ahora `20`.
- **Nombres: ruido y huecos a la vez.** `Vega Global Holdings` coincidía con `Orion Global Holdings`, y `Sergey` no coincidía con `Sergei`.
- **Auditoría incompleta.** El manifiesto no permitía repetir una corrida ni registraba el hash de todas las respuestas usadas.
- **Paquete roto.** El comando `osint-edd` no arrancaba una vez instalado.

Lección aplicada: cada corrección tiene un test de regresión, y los casos difíciles que siguen fallando se publican en el benchmark en lugar de ocultarse.
