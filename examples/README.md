# Ejemplos

Tres corridas de referencia, cada una con caché vacía y con caché caliente.

| Caso | Entrada | Qué ilustra |
|---|---|---|
| `01_clean_regulated` | Renta 4 Banco, S.A. | Entidad supervisada: cuánto ruido deja una entidad corriente |
| `02_known_enforcement` | Bank Melli Iran | Entidad en listas oficiales de sanciones: coincidencias que exigen revisión |
| `03_degraded_exit20` | Sociedad ficticia, con la lista de la ONU en un dominio `.invalid` | Fuente caída: nivel `indeterminado` y código `20` |

Las entidades reales son sociedades, no personas, y se eligieron solo para ilustrar la herramienta. Los resultados de 01 y 02 dependen de las fuentes ese día: una entidad sin incidencias puede dar `10` por homónimos o noticias sin clasificar, y `20` si una fuente falla.

## Cómo ejecutarlos

```bash
python examples/run_examples.py                      # los tres casos
python examples/run_examples.py 03_degraded_exit20   # uno solo; este no necesita red
```

Cada caso genera:

- `examples/<caso>/out/`: salida completa. Git la ignora porque puede contener datos personales.
- `examples/<caso>/resumen.md`: versión publicable, con la ficha ejecutiva, las coincidencias en listas y el estado y duración de cada fuente. Omite titulares, rutas y configuración.

## Resultados

| Caso | Fecha | Frío (s) | Código | Con caché (s) | Código |
|---|---|---:|---:|---:|---:|
| [`01_clean_regulated`](01_clean_regulated/resumen.md) | 2026-12-22 | 91,5 | 20 | 44,4 | 20 |
| [`02_known_enforcement`](02_known_enforcement/resumen.md) | 2026-12-22 | 91,0 | 20 | 53,2 | 20 |
| [`03_degraded_exit20`](03_degraded_exit20/resumen.md) | 2026-12-22 | 0,5 | 20 | 0,4 | 20 |

Lectura de esta corrida:

- **01:** ninguna coincidencia en las cuatro listas oficiales. No sale «limpio» porque faltó la prensa: GDELT no respondió.
- **02:** tres hits duros (UE, OFAC y Reino Unido) y siete coincidencias parciales con entidades de nombre parecido o relacionadas, que debe revisar una persona. El código es `20` y no `10` porque también faltó GDELT, y la cobertura incompleta prevalece.
- La corrida «con caché» sigue tardando porque volvió a intentar GDELT. Esa parte refleja los reintentos, no la velocidad de la caché.

GDELT es un servicio público y gratuito que se satura. Si falla, este comando conserva lo ya descargado y pide solo lo que falta:

```bash
python examples/run_examples.py 02_known_enforcement --conservar-cache
```

## Antes de publicar un resumen

- [ ] Ninguna persona física en la ficha ni en las coincidencias.
- [ ] Las coincidencias se han contrastado con la lista oficial.
- [ ] El recuento de prensa no se presenta como un hecho sobre la entidad.
