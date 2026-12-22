# Seguridad

Para comunicar una vulnerabilidad de forma privada, utilice el reporte privado de GitHub desde **Security and quality → Report a vulnerability** o directamente en https://github.com/joami3/osint-edd-screener/security/advisories/new. No abra una incidencia pública con datos personales ni detalles explotables.

## Amenazas cubiertas

| Amenaza | Medida | Código |
|---|---|---|
| XXE y expansión de entidades en XML externo | `defusedxml` obligatorio, sin alternativa; DTD y entidades prohibidas, también en UTF-16 y UTF-32 | `validation.parse_xml_strict` |
| Página de error o de WAF servida con HTTP 200 | Detección de HTML y validación estructural por fuente | `validation.looks_like_html`, `validate_*` |
| Lista truncada o con esquema cambiado | Cabecera o mayoría de filas válidas y umbral `min_records` | `validation.py`, `load_watchlists` |
| Inyección de fórmulas en CSV | Prefijo `'` en celdas que empiezan por `=`, `+`, `-`, `@`, tabulador o CR | `text_utils.sanitize_csv_cell` |
| Claves API en disco | Las claves van en cabeceras; los parámetros secretos conocidos se eliminan de la URL guardada; el manifiesto guarda ruta y hash de la configuración, no su contenido | `http_client.build_url_redacted`, `build_replay_info` |
| URLs con esquemas peligrosos | Solo `http` y `https` | `is_http_url`, `safe_url` |
| Respuestas desmesuradas | Límite `max_bytes` por petición, también durante la descarga | `HardenedHttpClient._read_limited` |
| Caché alterada o corrupta | SHA-256 al leer; `replay_from_manifest.py` lo contrasta con el manifiesto | `HardenedHttpClient._read_cache` |

## Qué no cubre

- No cifra la caché ni los informes, que contienen nombres y posibles datos personales: protéjalos con permisos, cifrado de disco y un plazo de borrado.
- Los manifiestos no van firmados: quien pueda modificar a la vez manifiesto y caché puede falsear una corrida.
- No oculta los nombres consultados a los proveedores externos ni protege una clave escrita directamente en la URL de un endpoint personalizado.
