# osint-edd-screener

Herramienta local de cribado OSINT y *Enhanced Due Diligence* (EDD) para sociedades, accionistas, directivos y entidades relacionadas. Consulta fuentes públicas y abiertas (listas oficiales de sanciones, watchlists, medios adversos, registros GLEIF/VIES, listas locales de jurisdicciones/debarment/supervisores y huella digital opcional), genera un informe estructurado y deja trazabilidad auditable de fuentes, estados y snapshots.

Los resultados son **indicios para revisión humana**: una coincidencia por nombre no confirma identidad y la ausencia de resultados no equivale a ausencia de riesgo. No constituye asesoramiento legal ni toma decisiones automatizadas sobre personas (RGPD art. 22).

## 1. Qué hace

- Extrae o acepta entidades (sociedades y personas) desde un `analysis_bundle.json`, una ficha JSON standalone (`name`, `nombre` o `razon_social`), un JSON `--entities`, `--company` o documentación procesada por el pipeline KYB opcional.
- Consulta listas oficiales de sanciones: OFAC SDN (con ALT/ADD), UN Consolidated List, UK OFSI Consolidated List y EU Consolidated Financial Sanctions List.
- Consulta fuentes opcionales/configurables: OpenSanctions (API key), listas locales CSV/TSV/JSON, noticias (GDELT, NewsAPI opcional, RSS de Google/Bing News bajo flag y feeds RSS/Atom personalizados), registro GLEIF (LEI) y VIES (VAT intracomunitario), jurisdicciones de riesgo (FATF, EU AML, EU tax), debarment (US CSL, World Bank, EU EDES) y supervisores (CNMV, FCA) mediante ficheros locales con SHA-256 opcional.
- Comprobaciones opcionales de huella digital (`--enable-footprint` o configuración): RDAP, DNS-over-HTTPS (MX/NS/DMARC) y Certificate Transparency (crt.sh).
- Puntúa el riesgo por entidad y globalmente, clasifica medios adversos con reglas locales ES/EN y exporta:
  - `edd_report.json`: informe estructurado.
  - `edd_report.md`: informe legible para analistas.
  - `edd_findings.csv`: hallazgos tabulares.
  - `run_manifest.json` y `edd_manifest.json`: manifiestos con hashes, versiones, opciones, estados de fuentes y código de salida.
  - Caché HTTP local (por defecto `<output>/cache`, o la ruta indicada con `--cache-dir`).

## 2. Arquitectura

- `kyb_edd.py`: CLI y orquestador principal (carga de configuración, preparación de entidades, parsers de fuentes, matching, scoring, generación de informes y manifiestos).
- `src/edd_screener/`: paquete con módulos reutilizables:
  - `http_client.py`: cliente HTTP con caché condicional (ETag/If-Modified-Since), límites de tamaño, reintentos, modo offline y SHA-256.
  - `validation.py`: validación estricta de XML/CSV externos y detección de páginas HTML de error.
  - `matching.py`, `identifiers.py`, `risk_rules.py`, `text_utils.py`, `models.py`: normalización, identificadores, reglas de riesgo, modelos y utilidades de saneamiento/hashing.
  - `manifest.py`: construcción de `run_manifest.json`.
  - `sources/`: adaptadores de `jurisdictions`, `debarment`, `supervisors` y `footprint`.
- `benchmark/`: casos sintéticos y script de benchmark (`run_benchmark.py`).
- `test_kyb_edd.py`: suite de tests.
- `config.example.json`: ejemplo de configuración para uso real.

## 3. Instalación y quickstart

Requisitos declarados en `pyproject.toml`: Python `>=3.11` y dependencias `requests>=2.31,<3.0` y `defusedxml>=0.7,<1.0` (las mismas de `requirements.txt`).

```bash
python -m pip install -r requirements.txt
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

Quickstart usando `config.example.json`:

```bash
python kyb_edd.py --input ficha.json --config config.example.json --output edd_out
```

También puede indicarse solo una sociedad con `--company "Sociedad Ejemplo S.L."` o consultar todas las opciones con:

```bash
python kyb_edd.py --help
```

**Importante sobre `min_records`:** `DEFAULT_CONFIG["min_records"]` usa `1` para todos los umbrales (`ofac_sdn`, `un_sc`, `uk_ofsi`, `eu_fsf`), pensado para smoke tests y tests unitarios. En uso real deben configurarse umbrales como los de `config.example.json` (`5000`, `500`, `1000`, `1000`) acordes a las listas vigentes; de lo contrario la comprobación de mínimos no detectará listas truncadas.

Las claves API opcionales pueden definirse en configuración o por variables de entorno (`KYB_EDD_OPENSANCTIONS_KEY`/`OPENSANCTIONS_API_KEY`, `KYB_EDD_NEWSAPI_KEY`/`NEWSAPI_KEY`, `KYB_EDD_US_CSL_KEY`/`CSL_API_KEY`). El contacto para el User-Agent puede indicarse con `--contact` o `KYB_EDD_CONTACT`.

## 4. Política fail-closed y códigos de salida

- **Cobertura de watchlists:** se exige que **todas** las listas oficiales de sanciones/watchlist habilitadas respondan en estado `ok`. Si una fuente falla, queda por debajo del mínimo (`incomplete`) o queda parcial, la cobertura no es completa.
- **Cobertura de noticias:** requiere al menos una fuente de noticias en estado `ok` o `partial`.
- **Cobertura global:** `screening_complete` exige cobertura de watchlists y noticias y que no existan fuentes en `degraded`, `partial`, `incomplete` o `unavailable`. Si la cobertura es incompleta y la puntuación global es `< 40`, el nivel global se marca como `indeterminado`.
- **Fuentes `partial`:** se conservan los datos parciales disponibles, pero la fuente se registra en `degraded_sources`; esto invalida `screening_complete` y provoca salida `20` (fail-closed).
- **Noticias `unclassified`:** los resultados sin palabra clave local se conservan con categoría `unclassified`, severidad `low` y `requires_human_review: true`; no se descartan silenciosamente.
- **Ausencia de resultados:** nunca se interpreta como ausencia de riesgo cuando la cobertura es incompleta.

Códigos de salida implementados (`src/edd_screener/__init__.py` y `compute_exit_code`):

| Código | Significado |
| --- | --- |
| `0` | Cribado limpio sin alertas ni fuentes degradadas. |
| `1` | Error inesperado. |
| `2` | Error de CLI, entrada o configuración. |
| `10` | Alertas para revisión humana (`alert_count > 0`, `hard_hits_count > 0` o puntuación global `>= 20`). |
| `20` | Fuente degradada/incompleta/parcial/no disponible (fail-closed). Tiene prioridad sobre `10`. |

## 5. Seguridad y trazabilidad

- **XML externo con `defusedxml` obligatorio:** `parse_xml_strict` rechaza `DOCTYPE`/`ENTITY`, aplica límites de tamaño y detecta respuestas HTML de error; hay validadores estructurales específicos para UN SC, EU FSF, OFAC SDN y UK OFSI.
- **Saneamiento CSV:** validación estructural de cabeceras/columnas de OFAC SDN y UK OFSI, y neutralización de inyección de fórmulas en la exportación `edd_findings.csv` (`sanitize_csv_cell` para celdas que empiezan por `=`, `+`, `-`, `@`, tabulador o CR).
- **Caché HTTP verificable:** contenido comprimido en `.bin.gz` con metadatos `.json`; se valida el SHA-256 del contenido al leer la caché, se usan ETag/If-Modified-Since para peticiones condicionales, escritura atómica de ficheros y modo `--offline` sin red. Los parámetros de consulta sensibles conocidos (`api_key`, `apikey`, `access_key`, `secret`, `subscription-key`) se excluyen de la URL persistida.
- **Manifiestos reproducibles:** `run_manifest.json` y `edd_manifest.json` incluyen versiones de herramienta/reglas/parser, código de salida, opciones, estado y `snapshot_sha256`/`snapshot_date` de fuentes, y hashes SHA-256 de los ficheros generados.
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

Benchmark sintético:

```bash
python benchmark/run_benchmark.py
```

Limitaciones conocidas:

- El pipeline de documentos en bruto (PDF, DOCX, XLSX, CSV, TXT, MD) depende de los módulos opcionales `kyb_preprocess` y `kyb_analysis`, no incluidos en este repositorio; sin ellos deben aportarse `analysis_bundle.json`, ficha JSON, `--entities` o `--company`. Los tests que requieren esos módulos se omiten si no están instalados.
- Las coincidencias por nombre pueden ser homónimos; la identidad debe verificarse documentalmente por un analista.
- GLEIF depende de LEI disponibles y VIES de identificadores fiscales UE; los registros oficiales pueden estar desactualizados o no cubrir todas las jurisdicciones.
- Las fuentes de noticias y listas pueden cambiar sus condiciones de uso; revise la configuración y los términos vigentes antes de usar cada fuente.
- La caché local y las salidas pueden contener PII; aplique control de acceso, minimización y política de retención.
- La herramienta no sustituye el juicio del analista ni constituye asesoramiento legal.
