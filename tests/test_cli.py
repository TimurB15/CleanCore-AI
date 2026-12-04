"""CLI tests: `cleancore engines | analyze | clean` through cli.main([...]). Harmless synthetic inputs only."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from tests.fixtures import scenarios as sc


@pytest.fixture(autouse=True)
def quiet_settings(isolated_home):
    """The CLI loads settings from CLEANCORE_HOME; keep it offline and fast."""
    from cleancore.core.config import Settings

    isolated_home.mkdir(parents=True, exist_ok=True)
    (isolated_home / "settings.json").write_text(
        Settings(ai_mode="off", enable_clamav=False).model_dump_json(), encoding="utf-8")


def run(argv, capsys):
    from cleancore.cli import main

    code = main(argv)
    return code, capsys.readouterr().out


def test_engines(capsys):
    code, out = run(["engines"], capsys)
    assert code == 0
    for name in ("authenticode", "yara", "capa", "floss", "clamav"):
        assert name in out


def test_analyze_json(tmp_path, capsys):
    data, _ = sc.zip_with_marker()
    src = sc.write(tmp_path / "bundle.zip", data)
    code, out = run(["analyze", str(src), "--json"], capsys)
    assert code == 0
    doc = json.loads(out)
    assert doc["identity"]["sha256"] == sc.sha256(data)
    assert any(f["kind"] == "detection" for f in doc["findings"])
    assert sc.file_sha256(src) == sc.sha256(data)


def test_analyze_text(tmp_path, capsys):
    src = sc.write(tmp_path / "hello.exe", sc.clean_pe())
    code, out = run(["analyze", str(src)], capsys)
    assert code == 0
    assert "no_threat_detected" in out


def test_clean_not_needed_exit_0(tmp_path, capsys):
    src = sc.write(tmp_path / "in" / "hello.exe", sc.clean_pe())
    out_dir = tmp_path / "out"
    code, out = run(["clean", str(src), "-o", str(out_dir)], capsys)
    assert code == 0
    assert "not_needed" in out
    assert not (out_dir / "hello.exe").exists()


def test_clean_repairable_exit_0(tmp_path, capsys):
    data, harmless = sc.zip_with_marker()
    src = sc.write(tmp_path / "in" / "bundle.zip", data)
    out_dir = tmp_path / "out"
    code, out = run(["clean", str(src), "-o", str(out_dir), "--json"], capsys)
    assert code == 0, out
    produced = out_dir / "bundle.zip"
    assert produced.is_file()
    with zipfile.ZipFile(produced) as zf:
        assert zf.namelist() == ["notes.txt"]
        assert zf.read("notes.txt") == harmless
    last = json.loads(out.strip().splitlines()[-1])
    assert last["outcome"] == "repairable"
    assert Path(last["output"]).resolve() == produced.resolve()
    assert sc.file_sha256(src) == sc.sha256(data)


def test_clean_refusal_exit_2(tmp_path, capsys):
    src = sc.write(tmp_path / "in" / "update.ps1", sc.PS1_ENCODED_CRADLE.encode())
    out_dir = tmp_path / "out"
    code, out = run(["clean", str(src), "-o", str(out_dir)], capsys)
    assert code == 2
    assert "unrecoverable" in out
    assert "quarantine" in out.lower()
    assert not (out_dir / "update.ps1").exists()


def test_clean_uncertain_without_approval_exit_2(tmp_path, capsys):
    data, _ = sc.unsigned_overlay_marker()
    src = sc.write(tmp_path / "in" / "setup.exe", data)
    out_dir = tmp_path / "out"
    code, out = run(["clean", str(src), "-o", str(out_dir)], capsys)
    assert code == 2
    assert "uncertain" in out
    assert "--approve-uncertain" in out
    assert not (out_dir / "setup.exe").exists()


def test_clean_approve_uncertain(tmp_path, capsys):
    data, image = sc.unsigned_overlay_marker()
    src = sc.write(tmp_path / "in" / "setup.exe", data)
    out_dir = tmp_path / "out"
    code, out = run(["clean", str(src), "-o", str(out_dir), "--approve-uncertain"], capsys)
    assert code == 0, out
    produced = out_dir / "setup.exe"
    assert produced.read_bytes() == image
    assert "Verified: False" in out
    assert sc.file_sha256(src) == sc.sha256(data)
