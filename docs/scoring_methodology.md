# Metodología de puntuación

Valores de `kyb_edd.py` 2.1.0. La puntuación ordena la revisión humana: los pesos son criterio experto, no están calibrados con datos y no expresan una probabilidad.

**Entidad** = mín(100, listas + prensa + registro). **Global** = máximo de las entidades.

| Bloque | Puntos | Tope |
|---|---|---:|
| Listas (base × factor) | sanciones 90 · PEP 55 · debarment o búsqueda 45 · resto 35 | 100 |
| Prensa adversa (por noticia) | crítica 45 · alta 28 · media 14 · baja o sin clasificar 5 | 55 |
| Registro (por anomalía) | `LEI_NAME_MISMATCH` 18 · `VAT_INVALID` 15 · `LEI_NOT_FOUND` 12 · `LEI_NOT_ACTIVE` 10 · `VAT_NAME_MISMATCH` 6 · `REGISTRY_ID_NOT_CORROBORATED` 4 · `LEI_NAME_VARIATION` 3 | 40 |

**Factor de coincidencia en listas:** identificador o nombre exacto 1,0 · fuerte 0,85 · parcial 0,65 · resultado de API `score/100`, entre 0,5 y 1,0 · otro 0,8. Las entradas con el mismo tipo de hallazgo y el mismo nombre principal puntúan una sola vez, con el valor más alto; el resto se suma.

**Nombres:** solo generan coincidencia las similitudes ≥ 80 (`watchlist_min_score`). Compartir únicamente palabras genéricas (`global`, `capital`, `group`...) da 60. Si cada nombre tiene una palabra propia que contradice a la otra, da 76 como máximo, salvo que compartan tres distintivas, o dos y la diferencia sea genérica.

**Límites de la búsqueda de nombres:** con dos de tres palabras iguales y la tercera distinta no hay coincidencia: separa a García de Garrido, pero puede callar un error de registro. Antes de puntuar, el índice de listas solo recupera entradas con al menos una palabra idéntica; si todas varían por transliteración (`Dmitriy Petroff` / `Dmitri Petrov`), el candidato no se compara. Los alias y los identificadores de la ficha reducen ambos riesgos.

**Niveles:** crítico ≥ 70 · alto ≥ 40 · medio ≥ 20 · bajo < 20. Con cobertura incompleta y puntuación global < 40, el nivel global es `indeterminado`.

Jurisdicciones de riesgo y huella digital generan hallazgos y código de salida `10`, pero no suman puntos.

## Invariantes (comprobados en `test_scoring_invariants.py`)

- La prensa adversa sola no pasa de 55: nunca llega a crítico, por muchas noticias que haya.
- Una coincidencia PEP exacta sola (55, alto) queda por debajo de una sanción exacta (90, crítico). Ser PEP no es una infracción.
- Las anomalías de registro solas no pasan de 40.
- La atribución de prensa (`direct`, `ambiguous`, `article_level`) orienta la lectura y no cambia la puntuación.
- Una fuente degradada da código `20` aunque haya alertas (`10`), y no rebaja una puntuación ≥ 40. El nivel `indeterminado` también da siempre `20`.

Los topes son por bloque: una coincidencia PEP con prensa adversa sí puede llegar a crítico.

## Alcance (RGPD art. 22)

La herramienta aporta indicios a una persona que decide. Ni la puntuación, ni el nivel, ni el veredicto de la ficha ejecutiva deben usarse para aceptar, rechazar o bloquear a nadie de forma automática. La identidad de cada coincidencia se verifica con documentos.
