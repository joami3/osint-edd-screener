"""Pruebas de scripts/replay_from_manifest.py. La repeticion usa un subproceso con --offline."""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from test_phase3_regression import COMPANY, read_json, run_cli

SCRIPT = Path(__file__).resolve().parent / "scripts" / "replay_from_manifest.py"


def replay(manifest: Path, output: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--manifest", str(manifest), "--output-dir", str(output), *extra],
        capture_output=True, text=True, encoding="utf-8", timeout=60, check=False,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
    )


@pytest.fixture
def original(tmp_path, monkeypatch) -> Path:
    code, out = run_cli(tmp_path, monkeypatch, titles=(f"{COMPANY} condenada por fraude",))
    assert code == 10
    return out


def rewrite(manifest: Path, target: Path, **changes: object) -> Path:
    target.write_text(json.dumps({**read_json(manifest), **changes}), encoding="utf-8")
    return target


def test_valid_manifest_reproduces_the_run(original, tmp_path):
    result = replay(original / "run_manifest.json", tmp_path / "rep")
    assert result.returncode == 10, result.stderr
    assert "Resultado identico" in result.stdout
    first, second = read_json(original / "edd_report.json"), read_json(tmp_path / "rep" / "edd_report.json")
    assert first["generated_at"] == second["generated_at"]
    assert first["findings"] == second["findings"] and first["overall"] == second["overall"]


def test_altered_cache_exits_20_without_replaying(original, tmp_path):
    entry = read_json(original / "run_manifest.json")["replay"]["http_cache"][0]
    path = original / "cache" / "http" / f"{entry['key']}.bin.gz"
    path.write_bytes(gzip.compress(b"contenido manipulado"))
    result = replay(original / "run_manifest.json", tmp_path / "rep")
    assert result.returncode == 20 and "hash distinto" in result.stderr
    assert not (tmp_path / "rep").exists()


def test_altered_manifest_hash_exits_20(original, tmp_path):
    sources = read_json(original / "run_manifest.json")["sources"]
    for source in sources:
        if source["sha256"]:
            source["sha256"] = "0" * 64
    manifest = rewrite(original / "run_manifest.json", tmp_path / "m.json", sources=sources)
    assert replay(manifest, tmp_path / "rep").returncode == 20


def test_missing_cache_and_changed_config_exit_20(original, tmp_path):
    manifest = original / "run_manifest.json"
    empty = replay(manifest, tmp_path / "rep", "--cache-dir", str(tmp_path / "vacia"))
    assert empty.returncode == 20 and "falta" in empty.stderr
    (tmp_path / "cfg.json").write_text("{}", encoding="utf-8")
    changed = replay(manifest, tmp_path / "rep")
    assert changed.returncode == 20 and "config: hash distinto" in changed.stderr


def test_diverging_result_exits_20(original, tmp_path):
    overall = {**read_json(original / "run_manifest.json")["overall"], "risk_score": 1.0}
    manifest = rewrite(original / "run_manifest.json", tmp_path / "m.json", overall=overall)
    result = replay(manifest, tmp_path / "rep")
    assert result.returncode == 20 and "risk_score" in result.stderr


def test_manifest_without_inputs_reports_the_gap(original, tmp_path):
    manifest = rewrite(original / "run_manifest.json", tmp_path / "m.json", replay=None)
    result = replay(manifest, tmp_path / "rep")
    assert result.returncode == 2
    assert "bloque 'replay'" in result.stderr and "--offline" in result.stderr and "--company=..." in result.stderr
    assert not (tmp_path / "rep").exists()


@pytest.mark.parametrize("content", ["{no json", "[]", "{}", '{"sources": [1], "cache_dir": "x"}'])
def test_invalid_manifest_exits_2(content, tmp_path):
    manifest = tmp_path / "m.json"
    manifest.write_text(content, encoding="utf-8")
    assert replay(manifest, tmp_path / "rep").returncode == 2


def test_refuses_to_overwrite_the_original(original):
    assert replay(original / "run_manifest.json", original).returncode == 2
