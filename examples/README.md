# Ejemplos

Tres corridas de referencia, cada una con caché vacía y con caché caliente.

| Caso | Entrada | Qué ilustra |
|---|---|---|
| `01_clean_regulated` | [PENDIENTE: entidad supervisada] | Entidad sin incidencias conocidas |
| `02_known_enforcement` | [PENDIENTE: entidad con sanción pública y firme] | Alertas que exigen revisión |
| `03_degraded_exit20` | Sociedad ficticia y lista ONU en un dominio `.invalid` | Fuente caída: `indeterminado` y código `20` |

Los códigos de los casos 01 y 02 dependen de la entidad y del estado de las fuentes ese día. Una entidad sin incidencias puede dar `10` por homónimos o por noticias sin clasificar.

## Cómo ejecutarlos

1. Sustituya los marcadores de `ficha.json` en los casos 01 y 02.
2. Ejecute `python examples/run_examples.py`, o un solo caso: `python examples/run_examples.py 03_degraded_exit20`.
3. Copie la tabla que imprime en la sección siguiente.

Las salidas quedan en `examples/<caso>/out/`, excluida de git. Los casos 01 y 02 usan `config.example.json`.

## Resultados

| Caso | Fecha | Frío (s) | Código | Con caché (s) | Código |
|---|---|---:|---:|---:|---:|
| `01_clean_regulated` | [PENDIENTE DE EJECUCION REAL] | | | | |
| `02_known_enforcement` | [PENDIENTE DE EJECUCION REAL] | | | | |
| `03_degraded_exit20` | [PENDIENTE DE EJECUCION REAL] | | | | |

## Antes de publicar una salida

- [ ] Sin nombres de personas físicas en `edd_report.*`, `edd_findings.csv` ni en los titulares.
- [ ] Sin identificadores (NIF, LEI, fechas de nacimiento, documentos) que no sean necesarios.
- [ ] Sin rutas locales ni nombre de usuario en `run_manifest.json` y `edd_manifest.json` (`input`, `cache_dir`, `replay`).
- [ ] Sin correo de contacto ni claves en la configuración.
- [ ] La carpeta `cache/` no se publica: contiene las consultas y las respuestas completas.
- [ ] En el caso 02, el hecho citado es público y firme, y se enlaza la fuente oficial.
