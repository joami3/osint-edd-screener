# Benchmarks

| Script | Datos | Qué mide |
|---|---|---|
| `run_benchmark.py` | `cases.json` (22 casos sintéticos) | Regresión básica de nombres y prensa |
| `run_name_benchmark.py` | `name_matching_pairs.jsonl` (35 pares curados) | Fallos de `name_similarity` en casos difíciles, por umbral |
| `run_ablation.py` | `adverse_media_real.jsonl` (76 titulares reales, [no publicado](#por-qué-no-se-publica-el-corpus)) | Efecto de cada regla de prensa adversa |

Los dos primeros usan casos inventados para tensar el código: sus cifras no estiman el rendimiento real.

### Cómo leer `run_name_benchmark.py`

- Son 35 pares elegidos por difíciles, no una muestra: la tabla sirve para comparar versiones, no para estimar el rendimiento en producción. `test_name_similarity.py` prueba las mismas reglas con otros nombres.
- `review_justified` marca pares de identidades distintas en los que una alerta es deseable. En cribado AML merecen revisión humana y no cuentan como fallo, aunque sí figuran en la columna FP:
  - **NM07**, `Aurora, S.L.` / `Aurora S.A.`: puede ser la misma sociedad tras una transformación.
  - **NM33**, `Antonio García Pérez` / `Antonio Pérez García`: los apellidos invertidos son un error de registro habitual.
- **Limitación conocida, NM22** (`Banco Atlántico de Fomento` / `BAF`): los acrónimos puros no se resuelven, porque tres letras coinciden con demasiadas entidades. Declare el acrónimo como alias en la ficha.

| Umbral 0,80 | TP | FP | De ellos, revisión justificada | TN | FN |
|---|---:|---:|---:|---:|---:|
| 2.0.0 | 15 | 10 | 2 | 2 | 8 |
| 2.1.0 | 22 | 2 | 2 | 10 | 1 |

## Resultados con titulares reales

76 titulares de Google News RSS: 38 en español y 38 en inglés, 34 con riesgo y 42 sin él. Están repartidos por tipo de caso (campo `note`: directo, preventivo, absolución, regulador rutinario...), así que no son una muestra aleatoria de noticias y la proporción de casos difíciles es alta.

### Línea base, antes de ajustar las reglas

Es la medición más informativa: las reglas no se habían ajustado a estos titulares.

| Config | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0_raw` | 29 | 11 | 31 | 5 | 0,725 | 0,853 | 0,784 | 0,262 |
| `v1_preventive` | 29 | 8 | 34 | 5 | 0,784 | 0,853 | 0,817 | 0,190 |
| `v2_context_window` | 29 | 8 | 34 | 5 | 0,784 | 0,853 | 0,817 | 0,190 |
| `v3_full` | 29 | 5 | 37 | 5 | 0,853 | 0,853 | 0,853 | 0,119 |
| `v3_full`, español | 16 | 2 | 19 | 1 | 0,889 | 0,941 | 0,914 | 0,095 |
| `v3_full`, inglés | 13 | 3 | 18 | 4 | 0,812 | 0,765 | 0,788 | 0,143 |

### Después del ajuste: cifra *in-sample*

> **No es una estimación fuera de muestra.** Los patrones nuevos se escribieron tras ver los errores de estos mismos 76 titulares. La cifra comprueba que el ajuste hace lo previsto; no predice el rendimiento con noticias nuevas. Para eso hace falta otro lote, etiquetado antes de ejecutar el clasificador.

| Config | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `v0_raw` | 34 | 11 | 31 | 0 | 0,756 | 1,000 | 0,861 | 0,262 |
| `v3_full` | 34 | 3 | 39 | 0 | 0,919 | 1,000 | 0,958 | 0,071 |
| `v3_full`, español | 17 | 2 | 19 | 0 | 0,895 | 1,000 | 0,944 | 0,095 |
| `v3_full`, inglés | 17 | 1 | 20 | 0 | 0,944 | 1,000 | 0,971 | 0,048 |

### Por qué `v2_context_window` no cambia nada

Esa regla solo actúa sobre `fine`, `default` y `wanted`, y ninguna de las tres aparece en los 76 titulares. El lote no permite medirla, ni a favor ni en contra: su efecto solo está cubierto por casos sintéticos en `cases.json` y en los tests.

### Límites léxicos que no se corrigen

Los tres errores restantes exigen entender la frase. Una regla que los tapase ocultaría alertas reales.

| Caso | Titular (resumen) | Por qué falla |
|---|---|---|
| `R020` | El ministerio *podrá* bloquear cuentas si hay sospechas de blanqueo | Propuesta normativa: el delito es hipotético, pero el término es el mismo que en una noticia real |
| `R022` | «Prevención y detección de operaciones inusuales y lavado de dinero» | `Prevención` queda lejos del delito por una coordinación larga; ampliar el puente excluiría frases con infractores reales |
| `R094` | Sentencia que admite una condena por blanqueo tras la absolución en el delito previo | Doctrina legal: `conviction` y `acquittal` no se refieren a ningún acusado |

### Compromisos entre precisión y recall

- **Sanciones de Estados.** `US sanctions` a secas no alerta, y `sanciones de Estados Unidos`, `de la ONU` o `europeas` alertan como actuación regulatoria (`medium`), nunca como `critical`. Un titular como `US sanctions Chinese refinery` puede escaparse si no dice por qué (`accused of...`). La designación en sí la detecta el cruce con las listas oficiales, que no depende de la prensa.
- **Embargos.** Se detecta `embargan ... bienes`, no `embarga` ni `embargar`, que abundan en artículos divulgativos.
- **Descartado:** `seized assets` (subastas, política sobre activos congelados) e `investigating` (también lo hacen periodistas, científicos o la propia entidad cribada).

### Por qué no se publica el corpus

`adverse_media_real.jsonl` asocia a personas identificables con delitos, condenas y absoluciones. Son datos que el RGPD protege de forma reforzada (art. 10), y reunirlos en un fichero reutilizable va más allá de lo que hace falta para explicar una métrica. Además, los titulares pertenecen a sus medios.

La consecuencia es que **las cifras de esta sección no se pueden reproducir desde un clon**: solo se puede comprobar el método. Para eso están el código de `run_ablation.py`, la plantilla con el formato y los tests de `test_risk_rules_regression.py`, que cubren los mismos patrones con frases inventadas. Con un lote propio, el mismo comando da las métricas equivalentes.

## Cómo preparar un lote propio

1. Copie el formato de `adverse_media_real.template.jsonl`: un objeto JSON por línea, sin `is_example`.
2. Campos obligatorios: `text` (titular literal) y `expected_risk` (`true` o `false`). Recomendados: `id`, `language`, `url`, `published`, `note`.
3. Etiquete **antes** de ejecutar el clasificador. `expected_risk` responde a: «¿el titular atribuye a alguien un hecho adverso, presunto o probado?».
4. Busque equilibrio: cerca de la mitad sin riesgo, con casos difíciles (cumplimiento, absoluciones, archivo, `fine`, `default`, `wanted`), y español e inglés.
5. Tome los titulares de búsquedas normales, no solo de fallos conocidos: si no, la medida sale sesgada.
6. Guárdelo como `benchmark/adverse_media_real.jsonl`: git lo ignora para no publicar datos personales por error.

```bash
python benchmark/run_ablation.py
```

Con 76 casos, un solo error mueve las métricas entre 2 y 3 puntos. Publique siempre los recuentos TP, FP, TN y FN junto a los porcentajes.

Para comprobar que el script funciona sin datos reales:

```bash
python benchmark/run_ablation.py --input benchmark/adverse_media_real.template.jsonl --include-examples
```
