# Estado de las fuentes

Inventario de las fuentes implementadas en `kyb_edd.py` y `src/edd_screener/sources/`. La clasificación es conservadora y se basa en el código, no en mediciones de disponibilidad:

- **estable:** formato oficial con validador estructural propio y cobertura en tests.
- **beta:** funciona contra una API o feed externo, sin validador estructural específico o con límites del proveedor.
- **experimental:** depende de un fichero que prepara el usuario o tiene una limitación conocida.

Valores comunes, configurables: timeout de 20 s (conexión, máximo 10 s), 2 reintentos con espera exponencial y respeto de `Retry-After`, caché de 12 h (24 h en registro). «Defecto» indica el valor sin configuración.

## Listas de sanciones y watchlists

| Fuente | Estado | Defecto | API key | Validación fail-closed | Notas | Latencia |
|---|---|---|---|---|---|---|
| `ofac_sdn` | estable | sí | no | CSV: mayoría de filas válidas en las primeras 500; `min_records` | Sin ALT o ADD queda `partial` | [PENDIENTE TRAS EJECUCION REAL] |
| `un_sc` | estable | sí | no | XML estricto, raíz `CONSOLIDATED_LIST`; `min_records` | | [PENDIENTE TRAS EJECUCION REAL] |
| `uk_ofsi` | estable | sí | no | CSV: cabecera `Unique ID` y `Name type`; `min_records` | Hasta 128 MiB | [PENDIENTE TRAS EJECUCION REAL] |
| `eu_fsf` | estable | sí | no | XML estricto con `sanctionEntity`; `min_records` | La URL incluye el token público de descarga; hasta 128 MiB | [PENDIENTE TRAS EJECUCION REAL] |
| `opensanctions` | beta | sí, si hay clave | sí | Respuesta JSON | Única fuente de PEP incluida; sin clave no hay cobertura PEP | [PENDIENTE TRAS EJECUCION REAL] |
| `local_files` | beta | no | no | CSV, TSV o JSON con columna de nombre | La vigencia depende del usuario | no aplica |

`min_records` vale `1` por defecto: use los umbrales de `config.example.json` en producción.

## Noticias

| Fuente | Estado | Defecto | API key | Validación fail-closed | Límite de tasa | Latencia |
|---|---|---|---|---|---|---|
| `gdelt` | beta | sí | no | JSON; un 200 que no sea JSON cuenta como error | 6 s entre peticiones; se detiene con 403 o 429 | [PENDIENTE TRAS EJECUCION REAL] |
| `newsapi` | beta | sí, si hay clave | sí | JSON | Se detiene con 401, 403 o 429 | [PENDIENTE TRAS EJECUCION REAL] |
| `google_news_rss` | experimental | no | no | XML estricto | 1 s | [PENDIENTE TRAS EJECUCION REAL] |
| `bing_news_rss` | experimental | no | no | XML estricto | 1 s | [PENDIENTE TRAS EJECUCION REAL] |
| `custom_feeds` | experimental | no | no | XML estricto (RSS o Atom) | 1 s por host | [PENDIENTE TRAS EJECUCION REAL] |

Solo se analizan titular y entradilla: no se descargan artículos.

## Registro

| Fuente | Estado | Defecto | API key | Validación fail-closed | Notas | Latencia |
|---|---|---|---|---|---|---|
| `gleif` | beta | sí | no | JSON y dígitos de control del LEI | Máximo 30 consultas por corrida | [PENDIENTE TRAS EJECUCION REAL] |
| `vies` | beta | sí | no | JSON | Máximo 10 consultas; los estados miembros pueden no responder | [PENDIENTE TRAS EJECUCION REAL] |

## Jurisdicciones, debarment y supervisores

Todas son ficheros locales con SHA-256 opcional y están desactivadas por defecto. Un fichero ausente, alterado o en HTML deja la fuente en `degraded`.

| Fuente | Estado | API key | Notas |
|---|---|---|---|
| `fatf_lists`, `eu_aml_high_risk`, `eu_tax_non_cooperative` | experimental | no | Snapshot JSON preparado por el usuario |
| `us_csl` | experimental | no | CSV o JSON completo. Véase abajo |
| `worldbank_debarred`, `eu_edes` | experimental | no | CSV o JSON preparado por el usuario |
| `cnmv_warnings`, `fca_warnings` | experimental | no | CSV o JSON preparado por el usuario |

### US CSL: solo con fichero local

| Configuración | Estado de la fuente | Efecto |
|---|---|---|
| `us_csl_file` con el fichero completo | `ok` | Criba contra todas sus entradas |
| `us_csl_file` con una página de la API (`total` mayor que los registros incluidos) | `degraded` | Código `20` |
| Clave (`us_csl`, `KYB_EDD_US_CSL_KEY` o `CSL_API_KEY`) sin fichero | `unavailable`, sin ninguna petición | Código `20` |
| Ni clave ni fichero | No se consulta | Ninguno |

Hasta la 2.0.0, la clave descargaba los 50 primeros registros sin filtrar por entidad y los daba por `ok`. La API pagina y su documentación pública no aclara los límites, así que no se puede garantizar una búsqueda completa por entidad; hasta implementarla y contrastarla con una clave real, la clave sola se trata como falta de cobertura.

La ITA enlaza el fichero completo en su [página oficial](https://www.trade.gov/consolidated-screening-list): [JSON](https://data.trade.gov/downloadable_consolidated_screening_list/v1/consolidated.json) y [CSV](https://data.trade.gov/downloadable_consolidated_screening_list/v1/consolidated.csv). [PENDIENTE TRAS EJECUCION REAL: comprobar la carga del fichero vigente; los tests usan muestras mínimas].

## Huella digital

Desactivada por defecto (`--enable-footprint`).

| Fuente | Estado | API key | Validación | Latencia |
|---|---|---|---|---|
| `footprint_rdap` | experimental | no | JSON | [PENDIENTE TRAS EJECUCION REAL] |
| `footprint_dns` | experimental | no | JSON (DNS sobre HTTPS) | [PENDIENTE TRAS EJECUCION REAL] |
| `footprint_crtsh` | experimental | no | JSON | [PENDIENTE TRAS EJECUCION REAL] |

El campo `elapsed_ms` de cada fuente en `edd_report.json` sirve para completar las latencias.
