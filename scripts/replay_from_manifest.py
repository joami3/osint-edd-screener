"""Repite sin red una corrida de kyb_edd.py a partir de su run_manifest.json.

1. Comprueba los SHA-256 registrados contra la cache y los ficheros locales.
2. Relanza `kyb_edd.py --offline` con la fecha original y compara el resultado con el registrado.

Codigos de salida:
  20  falta un fichero, un hash no coincide o el resultado difiere del registrado.
  2   manifiesto ilegible, argumentos no validos o datos de entrada no registrados.
  *   en otro caso, el codigo de kyb_edd.py (igual al de la corrida original).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shlex
import subprocess
import sys
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

EXIT_INPUT_ERROR = 2
EXIT_SOURCE_DEGRADED = 20
KYB_EDD = Path(__file__).resolve().parents[1] / "kyb_edd.py"
COMPARED_FIELDS = (
    "risk_score", "risk_level", "screening_complete", "degraded_sources",
    "alert_count", "hard_hits_count", "manual_review_count",
)
FLAG_OPTIONS = {
    "no_news": "--no-news",
    "no_watchlists": "--no-watchlists",
    "no_registry": "--no-registry",
    "enable_public_rss": "--enable-public-rss",
    "enable_footprint": "--enable-footprint",
}


def load_manifest(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise ValueError("no tiene la estructura de run_manifest.json (falta la lista 'sources')")
    return data


def _file_sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _cache_sha256(path: Path) -> str | None:
    """Hash del contenido real; no se confia en el que declara el .json contiguo."""
    try:
        return hashlib.sha256(gzip.decompress(path.read_bytes())).hexdigest()
    except (OSError, EOFError, zlib.error):
        return None


def verify(manifest: dict[str, Any], cache_dir: Path) -> tuple[int, list[str]]:
    """Devuelve (hashes comprobados, errores)."""
    replay = manifest.get("replay") or {}
    errors: list[str] = []
    checked = 0
    http_dir = cache_dir / "http"
    verified: set[str] = set()

    for entry in replay.get("http_cache") or []:
        checked += 1
        actual = _cache_sha256(http_dir / f"{entry['key']}.bin.gz")
        if actual is None:
            errors.append(f"cache: falta o es ilegible {entry['key']}.bin.gz")
        elif actual != entry["sha256"]:
            errors.append(f"cache: hash distinto en {entry['key']}.bin.gz")
        else:
            verified.add(actual)

    references = [(name, replay.get(name)) for name in ("input", "entities", "config")]
    references += [("fuente local", ref) for ref in replay.get("local_files") or []]
    for label, ref in references:
        if not ref or not ref.get("sha256"):
            continue
        checked += 1
        actual = _file_sha256(Path(ref["path"]))
        if actual is None:
            errors.append(f"{label}: no se puede leer {ref['path']}")
        elif actual != ref["sha256"]:
            errors.append(f"{label}: hash distinto en {ref['path']}")
        else:
            verified.add(actual)

    # Hashes por fuente. En manifiestos sin bloque 'replay' son la unica referencia, y se buscan por
    # contenido porque no consta la clave de cache.
    pending = {
        str(src.get("sha256") or src.get("snapshot_sha256")): str(src.get("source", ""))
        for src in manifest["sources"] if src.get("sha256") or src.get("snapshot_sha256")
    }
    checked += len(pending)
    missing = {digest: name for digest, name in pending.items() if digest not in verified}
    if missing and http_dir.is_dir():
        available = {_cache_sha256(path) for path in http_dir.glob("*.bin.gz")}
        missing = {digest: name for digest, name in missing.items() if digest not in available}
    errors += [f"fuente {name}: ningun fichero con SHA-256 {digest[:12]}..." for digest, name in missing.items()]
    return checked, errors


def replay_arguments(manifest: dict[str, Any], cache_dir: Path, output_dir: Path) -> tuple[list[str], list[str]]:
    """Devuelve (argumentos de kyb_edd.py, datos de entrada que el manifiesto no registra)."""
    replay = manifest.get("replay")
    common = ["--offline", f"--cache-dir={cache_dir}", f"--output={output_dir}"]
    if manifest.get("timestamp_utc"):
        common.append(f"--as-of={manifest['timestamp_utc']}")
    if not isinstance(replay, dict):
        return common, ["bloque 'replay' (manifiesto anterior a 2.1.0 o generado fuera de la CLI)"]
    gaps: list[str] = []
    args: list[str] = []
    for name in ("input", "entities", "config"):
        ref = replay.get(name)
        if not ref:
            continue
        if not ref.get("sha256"):
            gaps.append(f"hash de --{name} ({ref.get('path')}): es una carpeta o no era legible")
        args.append(f"--{name}={ref['path']}")
    if replay.get("company"):
        args.append(f"--company={replay['company']}")
    if not (replay.get("input") or replay.get("entities") or replay.get("company")):
        gaps.append("entidad cribada (--input, --entities o --company)")
    flags = replay.get("flags") or {}
    args += [option for name, option in FLAG_OPTIONS.items() if flags.get(name)]
    for name in ("since_days", "max_news_per_entity"):
        if replay.get(name) is not None:
            args.append(f"--{name.replace('_', '-')}={replay[name]}")
    return args + common, gaps


def notices(manifest: dict[str, Any]) -> Iterator[str]:
    """Diferencias de entorno que pueden explicar una divergencia."""
    rules = KYB_EDD.parent / "src" / "edd_screener" / "risk_rules.py"
    recorded = manifest.get("ruleset_sha256")
    if recorded and recorded != _file_sha256(rules):
        yield "las reglas actuales (risk_rules.py) no son las de la corrida original"
    options = manifest.get("options") or {}
    for key, variable in (("opensanctions_key_configured", "OPENSANCTIONS_API_KEY"), ("newsapi_key_configured", "NEWSAPI_KEY")):
        if options.get(key):
            yield f"la corrida original usaba clave API: definala en {variable} (el manifiesto no la guarda)"


def compare(original: dict[str, Any], repeated: dict[str, Any]) -> list[str]:
    old, new = original.get("overall") or {}, repeated.get("overall") or {}
    pairs = [(field, old.get(field), new.get(field)) for field in COMPARED_FIELDS]
    pairs.append(("exit_code", original.get("exit_code"), repeated.get("exit_code")))
    return [f"{field}: registrado {a!r}, repetido {b!r}" for field, a, b in pairs if a != b]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifica y repite sin red una corrida de kyb_edd.py")
    parser.add_argument("--manifest", required=True, type=Path, help="run_manifest.json de la corrida original")
    parser.add_argument("--cache-dir", type=Path, help="cache HTTP (por defecto, la registrada en el manifiesto)")
    parser.add_argument("--output-dir", required=True, type=Path, help="carpeta nueva para el informe repetido")
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except (OSError, ValueError) as exc:
        print(f"Error: manifiesto no valido: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    recorded_cache = (manifest.get("replay") or {}).get("cache_dir") or manifest.get("cache_dir")
    if args.cache_dir is None and not recorded_cache:
        print("Error: el manifiesto no registra cache_dir; indique --cache-dir", file=sys.stderr)
        return EXIT_INPUT_ERROR
    cache_dir = (args.cache_dir or Path(str(recorded_cache))).resolve()
    output_dir = args.output_dir.resolve()
    if output_dir == args.manifest.resolve().parent:
        print("Error: --output-dir sobrescribiria la corrida original", file=sys.stderr)
        return EXIT_INPUT_ERROR

    try:
        checked, errors = verify(manifest, cache_dir)
    except (AttributeError, KeyError, TypeError) as exc:
        print(f"Error: manifiesto no valido: bloque 'replay' o 'sources' mal formado ({exc!r})", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if errors:
        print("Verificacion FALLIDA (fail-closed):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return EXIT_SOURCE_DEGRADED
    print(f"Verificacion correcta: {checked} hashes comprobados", flush=True)

    replay_args, gaps = replay_arguments(manifest, cache_dir, output_dir)
    command = [sys.executable, str(KYB_EDD), *replay_args]
    if gaps:
        print("No se relanza: el manifiesto no registra lo siguiente:", file=sys.stderr)
        for gap in gaps:
            print(f"  - {gap}", file=sys.stderr)
        print("Complete la entrada y ejecute:", file=sys.stderr)
        has_entity = any(a.startswith(("--input=", "--entities=", "--company=")) for a in replay_args)
        placeholder = "" if has_entity else " <--input=... | --entities=... | --company=...>"
        rendered = subprocess.list2cmdline(command) if os.name == "nt" else shlex.join(command)
        print(f"  {rendered}{placeholder}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    for notice in notices(manifest):
        print(f"Aviso: {notice}", file=sys.stderr)
    code = subprocess.run(command, check=False).returncode
    try:
        repeated = load_manifest(output_dir / "run_manifest.json")
    except (OSError, ValueError) as exc:
        print(f"Error: la repeticion no genero un manifiesto legible: {exc}", file=sys.stderr)
        return code or EXIT_SOURCE_DEGRADED
    differences = compare(manifest, repeated)
    if differences:
        print("El resultado repetido DIFIERE del registrado:", file=sys.stderr)
        for difference in differences:
            print(f"  - {difference}", file=sys.stderr)
        return EXIT_SOURCE_DEGRADED
    print("Resultado identico al registrado")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
