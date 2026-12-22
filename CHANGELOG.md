# Cambios

## Sin publicar

- Corregido: GDELT rechazaba por longitud la consulta de noticias, que siempre ronda los 500 caracteres, y las corridas reales quedaban sin cobertura de prensa. Ahora se envía en bloques de 250 caracteres que cubren todos los términos, y se dividen más si GDELT los rechaza.
- Corregido: un error transitorio de GDELT servido con HTTP 200 ya no se guarda en caché durante 12 horas.
- GDELT responde 429 de forma esporádica y tarda en aceptar conexiones: ahora se espera hasta 45 s y se reintenta con pausas crecientes (`news.gdelt_timeout_seconds`, `news.gdelt_rate_limit_delay_seconds`). Lo ya obtenido queda en caché, así que repetir la corrida retoma lo que faltó.
- `examples/run_examples.py --conservar-cache` permite esa repetición en los ejemplos.

- Corregido: el país de la ficha no coincidía nunca con el de las listas oficiales. La ficha guarda un código (`ES`) y las listas suelen dar un nombre (`Spain`), y se comparaban como texto. Una sociedad con el mismo nombre y país salía como `JURISDICTION_MISMATCH` y no podía ser hit duro por nombre. **Las corridas nuevas pueden mostrar más hits duros**; la puntuación no cambia.
- Corregido: un país no reconocido ya no cuenta como contradicción (`NAME_MATCH_NO_JURISDICTION`), y un país escrito con nombre en la ficha ya no se recorta a dos caracteres.
- Corregido: los snapshots de jurisdicciones que solo indican el nombre del país coinciden también con fichas que dan el código.

- Corregido: el ejemplo `03_degraded_exit20` no simulaba la fuente caída en un clon, porque `.gitignore` excluía su `config.json`. Ahora se llama `edd_config.json`.
- Añadido: `run_examples.py` genera un `resumen.md` publicable por caso, sin titulares, rutas ni configuración.
- Eliminado: `edd_screener.reranker`, un contrato que ningún código usaba. Sigue disponible en la etiqueta `v2.1.0`.
- Documentación: resumen en inglés, motivo por el que no se publica el corpus de titulares y retirada de las latencias sin medir.

## 2.1.0 (2026-12-22)

### Cambios de comportamiento

- **Código de salida `20` cuando el nivel es `indeterminado`.** Con `--no-news`, `--no-watchlists` o esas fuentes desactivadas en la configuración, la CLI devolvía `0` si no había alertas (o `10` si las había). Los automatismos que usen esas opciones deben esperar `20`.
- **US CSL solo con fichero local.** Una clave de API sin `us_csl_file` deja la fuente en `unavailable` y el código en `20`. Antes descargaba los 50 primeros registros y los daba por `ok`.
- **Nombres:** dos de tres palabras iguales ya no bastan para generar una coincidencia, ni compartir solo palabras genéricas. A cambio se reconocen transliteraciones, iniciales, abreviaturas y nombres compuestos.

### Corregido

- `overall_level` es `undetermined` también cuando una fuente no oficial queda degradada y la puntuación es < 40.
- Prensa: el texto se cortaba a 500 caracteres antes de clasificar y se perdían términos al final de la entradilla.
- Prensa: titular y entradilla se unían sin punto, y una absolución en la entradilla podía ocultar una condena del titular.
- `normalize_domain` admite rutas con `@`, consultas, fragmentos e IDN. `safe_url` ya no recorta URLs; `kyb_edd.py` usa la misma función, y las noticias con URLs muy largas se conservan enteras. `text_utils.clean_text` respeta `max_chars`.
- XML: el rechazo de `DOCTYPE`/`ENTITY` cubre UTF-16 y UTF-32.
- OFAC SDN: se inspeccionan 500 filas en lugar de 50 y se exige mayoría de filas válidas.
- El límite de tasa de Bing News no llegaba a aplicarse.
- El comando `osint-edd` fallaba tras instalar porque el paquete no incluía `kyb_edd.py`.

### Cambiado

- `name_similarity` es simétrica: `J. Pérez` / `Juan Pérez` daba 93 en un orden y 0 en el otro. Las letras `ø`, `ł` o `ß` ya no parten la palabra.
- Reglas de prensa: las sanciones de Estados y organismos solo son críticas si hay una persona o entidad sancionada; `embargo de armas` y `arms embargo` dejan de serlo.
- Reglas de prensa: se reconocen la prevención en inglés y la variante latinoamericana (`fight fraud`, `prevención del lavado de dinero`), las absoluciones en voz activa (`acquits`, `absuelve`, `drops charges`) y los titulares `OFAC designates`, `embargan ... bienes` y `assets seized`.
- Reglas de prensa: `embargo`, `control de exportaciones`, `bienes de doble uso` y `sanciones internacionales` sueltos ya no son críticos; `embargo de bienes` es solo insolvencia.
- Reglas de prensa: los nombres de organismos y los términos amplios (`cnmv`, `ofac`, `fiscalia`, `export controls`...) exigen una expresión adversa; se excluyen las expresiones preventivas; el contexto de `fine`, `default` y `wanted` debe estar a ±80 caracteres; las absoluciones se evalúan por cláusula y no ocultan condenas ni archivos recurridos o anulados.
- `despido improcedente` pasa a la categoría `labor_dispute`, de severidad baja.
- La consulta de noticias alterna términos en español e inglés.

### Añadido

- Atribución de cada alerta de prensa a la entidad (`attribution_confidence`, `attribution_detail`), sin efecto en la puntuación.
- Ficha ejecutiva al inicio de `edd_report.md`.
- `run_manifest.json`: `engine_version`, `git_commit`, `ruleset_sha256`, `sha256` y `record_count` por fuente, y bloque `replay`.
- `scripts/replay_from_manifest.py` y opción `--as-of`, que solo se admite con `--offline`.
- Contrato `edd_screener.reranker`, sin implementación ni conexión con la CLI.
- Medición con 76 titulares reales: F1 0,853 y FPR 0,119 antes de ajustar las reglas (detalle en `benchmark/README.md`).
- Benchmarks de nombres y de ablación, `examples/`, `docs/`, `SECURITY.md` y siete ficheros de tests.

### Deuda conocida

- `kyb_edd.py` queda fuera de `mypy` por errores de tipado heredados, y exento de seis reglas de estilo de `ruff`.
- `kyb_edd.py` conserva copias propias de `clean_text`, `clean_company_suffix` y otras utilidades.
- El índice de listas busca candidatos por palabras exactas: si todas las palabras de un nombre son variantes, no llega a compararse.

## 2.0.0 (2026-12-20)

- Cribado de listas oficiales, noticias, registro, jurisdicciones, debarment, supervisores y huella digital, con política fail-closed, manifiestos y tests.
