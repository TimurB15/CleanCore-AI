"""Third-party YARA rule packs, the YARA Forge downloader (faked, no network), ClamAV database age, CLI and UI.

Only harmless synthetic strings are used as "signatures"; no malware and no EICAR file is ever written.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cleancore.core.config import Settings
from cleancore.detection import clamav_engine, rule_packs, yara_engine
from cleancore.detection.findings import EngineStatus, Severity
from cleancore.detection.rule_packs import RulePackError, RulePackManager

pytest.importorskip("yara_x")

HIGH_TOKEN = b"cleancore-synthetic-pack-token-high-7f3a"
MID_TOKEN = b"cleancore-synthetic-pack-token-mid-91be"
LOW_TOKEN = b"cleancore-synthetic-pack-token-low-c044"


def rule(name: str, token: bytes, score: int | None = None, extra_meta: str = "") -> str:
    meta = f'description = "synthetic {name}" author = "tests" license = "MIT"'
    if score is not None:
        meta += f" score = {score}"
    return (
        f'rule {name} {{ meta: {meta} {extra_meta} strings: $a = "{token.decode()}" condition: $a }}\n'
    )


def make_zip(members: dict[str, bytes | str], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in members.items():
            zf.writestr(name, data.encode() if isinstance(data, str) else data)
    return buf.getvalue()


@pytest.fixture(autouse=True)
def _fresh_cache():
    yara_engine.clear_pack_cache()
    yield
    yara_engine.clear_pack_cache()


@pytest.fixture
def manager(isolated_home: Path) -> RulePackManager:
    return RulePackManager(isolated_home)


def analyzer(settings: Settings):
    from cleancore.core.orchestrator import Analyzer

    return Analyzer(settings)


# ------------------------------------------------------------------------------------------ verdict mapping


def test_score_80_pack_rule_gives_malicious_verdict(manager, settings):
    from cleancore.core.evidence import Verdict

    manager.install_from_zip(make_zip({"rules/high.yar": rule("Synthetic_High", HIGH_TOKEN, 80)}), "testpack")
    result = analyzer(settings).analyze_bytes(b"prefix " + HIGH_TOKEN + b" suffix", "sample.bin")
    hits = [f for f in result.findings if f.source == "yara" and f.evidence.get("rule") == "Synthetic_High"]
    assert len(hits) == 1
    f = hits[0]
    assert f.kind == "detection" and f.severity == Severity.HIGH and f.confidence == pytest.approx(0.85)
    assert f.evidence["pack"] == "testpack" and f.evidence["score"] == 80
    assert f.title == "YARA [testpack]: Synthetic_High"
    assert result.verdict == Verdict.MALICIOUS


def test_score_50_pack_rule_is_indicator_only(manager, settings):
    from cleancore.core.evidence import Verdict

    manager.install_from_zip(make_zip({"mid.yar": rule("Synthetic_Mid", MID_TOKEN, 50)}), "testpack")
    result = analyzer(settings).analyze_bytes(b"xx" + MID_TOKEN, "sample.bin")
    hits = [f for f in result.findings if f.evidence.get("rule") == "Synthetic_Mid"]
    assert len(hits) == 1 and hits[0].kind == "indicator" and hits[0].severity == Severity.MEDIUM
    assert result.verdict != Verdict.MALICIOUS


@pytest.mark.parametrize(
    ("meta", "expected"),
    [
        ({"score": 100}, ("detection", Severity.HIGH, 0.85)),
        ({"score": 75}, ("detection", Severity.HIGH, 0.85)),
        ({"score": 74}, ("detection", Severity.MEDIUM, 0.7)),
        ({"score": "60"}, ("detection", Severity.MEDIUM, 0.7)),
        ({"score": 59}, ("indicator", Severity.MEDIUM, 0.6)),
        ({"score": 40}, ("indicator", Severity.MEDIUM, 0.6)),
        ({"score": 39}, ("indicator", Severity.LOW, 0.5)),
        ({}, ("indicator", Severity.LOW, 0.5)),
        ({"score": "n/a"}, ("indicator", Severity.LOW, 0.5)),
        ({"score": 90, "kind": "indicator"}, ("indicator", Severity.HIGH, 0.85)),
        ({"score": 30, "kind": "detection", "severity": "critical", "confidence": 0.9},
         ("detection", Severity.CRITICAL, 0.9)),
        ({"score": 80, "severity": 70}, ("detection", Severity.HIGH, 0.85)),  # foreign numeric scale ignored
        ({"score": 80, "confidence": 95}, ("detection", Severity.HIGH, 0.95)),  # percentage
    ],
)
def test_pack_score_mapping(meta, expected):
    kind, sev, conf = yara_engine.classify_rule(meta, third_party=True)
    assert (kind, sev) == expected[:2]
    assert conf == pytest.approx(expected[2])


def test_mid_score_pack_rule_gives_suspicious(manager, settings):
    from cleancore.core.evidence import Verdict

    manager.install_from_zip(make_zip({"m.yar": rule("Synthetic_65", MID_TOKEN, 65)}), "p65")
    result = analyzer(settings).analyze_bytes(MID_TOKEN, "s.bin")
    assert result.verdict == Verdict.SUSPICIOUS


# ------------------------------------------------------------------------------------------ robustness


def test_broken_rule_file_in_pack_does_not_disable_others(manager, settings):
    data = make_zip(
        {
            "good.yar": rule("Synthetic_Good", HIGH_TOKEN, 80),
            "broken.yar": "rule Broken { condition: $nope }\nrule Also_Good { strings: $a = \"zzq-synthetic-zzq\" "
            "condition: $a }",
            "syntax.yara": "rule Unterminated { strings: $a = \"x\" condition: ",
            "module.yar": 'import "magic"\nrule Uses_Magic { condition: magic.type() contains "PE" }',
        }
    )
    manager.install_from_zip(data, "mixed")
    manager.install_from_zip(make_zip({"other.yar": rule("Other_Pack", LOW_TOKEN, 90)}), "other")
    engine = yara_engine.YaraEngine(settings)
    ok, _version, detail = engine.available()
    assert ok
    assert "mixed:" in detail and "other: 1 rules" in detail
    assert "skipped" in detail  # broken rules / files are reported per pack
    names = {m["rule"] for m in engine.scan_bytes(HIGH_TOKEN + b" zzq-synthetic-zzq " + LOW_TOKEN)}
    assert {"Synthetic_Good", "Other_Pack"} <= names
    assert "Broken" not in names


def test_broken_pack_does_not_disable_builtin_rules(manager, settings, isolated_home):
    pack = yara_engine.packs_dir(isolated_home) / "garbage"
    pack.mkdir(parents=True)
    (pack / "x.yar").write_bytes(b"\xff\xfe not yara at all {{{{")
    engine = yara_engine.YaraEngine(settings)
    ok, _v, detail = engine.available()
    assert ok and "garbage" in detail
    from tests.fixtures.builders import SYNTHETIC_MARKER

    assert any(m["pack"] is None for m in engine.scan_bytes(b".." + SYNTHETIC_MARKER + b".."))


def test_pack_compiled_once_and_recompiled_on_change(manager, isolated_home, settings):
    manager.install_from_zip(make_zip({"a.yar": rule("Cache_A", HIGH_TOKEN, 80)}), "cache")
    pack = yara_engine.packs_dir(isolated_home) / "cache"
    first = yara_engine.load_pack(pack)
    assert yara_engine.load_pack(pack) is first  # cached
    path = pack / "a.yar"
    path.write_text(rule("Cache_B", HIGH_TOKEN, 80), encoding="utf-8")
    later = time.time() + 5
    os.utime(path, (later, later))
    second = yara_engine.load_pack(pack)
    assert second is not first
    names = [m["rule"] for m in yara_engine.YaraEngine(settings).scan_bytes(HIGH_TOKEN)]
    assert "Cache_B" in names and "Cache_A" not in names


def test_rule_packs_can_be_disabled(manager, settings):
    manager.install_from_zip(make_zip({"a.yar": rule("Off_Rule", HIGH_TOKEN, 80)}), "off")
    s = settings.model_copy(update={"enable_rule_packs": False})
    engine = yara_engine.YaraEngine(s)
    assert "disabled" in engine.available()[2]
    assert all(m["rule"] != "Off_Rule" for m in engine.scan_bytes(HIGH_TOKEN))


# ------------------------------------------------------------------------------------------ safe install


@pytest.mark.parametrize(
    "bad_name",
    ["../evil.yar", "rules/../../evil.yar", "/abs/evil.yar", "C:/evil.yar", "..\\evil.yar", "a/b:ads.yar"],
)
def test_path_traversal_rejected(manager, isolated_home, bad_name):
    data = make_zip({"ok.yar": rule("Ok", HIGH_TOKEN, 80), bad_name: rule("Evil", LOW_TOKEN, 80)})
    with pytest.raises(RulePackError):
        manager.install_from_zip(data, "trav")
    assert manager.list_packs() == []
    assert not (isolated_home / "evil.yar").exists()
    assert not (isolated_home.parent / "evil.yar").exists()


def test_zip_bomb_rejected(manager):
    bomb = make_zip({"bomb.yar": b"\0" * (40 * 1024 * 1024)})
    assert len(bomb) < 200_000
    with pytest.raises(RulePackError, match="zip bomb|compression ratio"):
        manager.install_from_zip(bomb, "bomb")
    assert manager.list_packs() == []


def test_total_size_cap(manager, monkeypatch):
    monkeypatch.setattr(rule_packs, "MAX_TOTAL_SIZE", 1000)
    data = make_zip({f"r{i}.yar": rule(f"R{i}", HIGH_TOKEN, 80) for i in range(20)})
    with pytest.raises(RulePackError, match="expands"):
        manager.install_from_zip(data, "big")


def test_archive_size_cap(manager, monkeypatch, tmp_path):
    monkeypatch.setattr(rule_packs, "MAX_ARCHIVE_SIZE", 100)
    p = tmp_path / "x.zip"
    p.write_bytes(make_zip({"a.yar": rule("A", HIGH_TOKEN, 80)}))
    with pytest.raises(RulePackError, match="larger"):
        manager.install_from_zip(p, "x")


def test_only_rule_files_are_extracted(manager, isolated_home):
    data = make_zip(
        {
            "README.md": "docs",
            "tools/run.exe": b"MZ" + b"\0" * 64,
            "rules/a.yar": rule("A1", HIGH_TOKEN, 80),
            "rules/sub/b.YARA": rule("B1", LOW_TOKEN, 10),
        }
    )
    info = manager.install_from_zip(data, "only-rules", source_url="https://example.invalid/r.zip",
                                    version="v1", license_note="DRL 1.1")
    files = sorted(p.name for p in (yara_engine.packs_dir(isolated_home) / "only-rules").iterdir())
    assert files == ["pack.json", "rules__a.yar", "rules__sub__b.YARA"]
    assert info.rule_files == 2 and info.rule_count == 2 and info.skipped_members == 2
    doc = json.loads((yara_engine.packs_dir(isolated_home) / "only-rules" / "pack.json").read_text("utf-8"))
    assert doc["archive_sha256"] == hashlib.sha256(data).hexdigest()
    assert doc["source_url"] == "https://example.invalid/r.zip" and doc["license_note"] == "DRL 1.1"


def test_empty_or_invalid_archives_rejected(manager):
    with pytest.raises(RulePackError, match="no .yar"):
        manager.install_from_zip(make_zip({"readme.txt": "x"}), "empty")
    with pytest.raises(RulePackError, match="valid zip"):
        manager.install_from_zip(b"not a zip", "junk")


@pytest.mark.parametrize("name", ["", "../x", "a/b", "con", "NUL.txt", ".hidden", "x" * 65, "bad name"])
def test_invalid_pack_names_rejected(manager, name):
    with pytest.raises(RulePackError):
        manager.install_from_zip(make_zip({"a.yar": rule("A", HIGH_TOKEN, 80)}), name)


def test_sha256_mismatch_rejected(manager):
    with pytest.raises(RulePackError, match="mismatch"):
        manager.install_from_zip(make_zip({"a.yar": rule("A", HIGH_TOKEN)}), "x", expected_sha256="00" * 32)


def test_list_replace_and_remove(manager):
    assert manager.list_packs() == []
    manager.install_from_zip(make_zip({"a.yar": rule("A", HIGH_TOKEN, 80)}), "alpha", version="1")
    manager.install_from_zip(
        make_zip({"a.yar": rule("A", HIGH_TOKEN, 80) + rule("B", LOW_TOKEN, 80)}), "alpha", version="2"
    )
    manager.install_from_zip(make_zip({"b.yar": rule("C", MID_TOKEN, 80)}), "beta")
    packs = {p.name: p for p in manager.list_packs()}
    assert set(packs) == {"alpha", "beta"}
    assert packs["alpha"].version == "2" and packs["alpha"].rule_count == 2
    assert len(packs["alpha"].archive_sha256) == 64 and packs["alpha"].installed_at
    assert not any(p.name.startswith(".") for p in manager.root.iterdir())  # no staging leftovers
    assert manager.remove("alpha") is True
    assert manager.remove("alpha") is False
    assert [p.name for p in manager.list_packs()] == ["beta"]
    with pytest.raises(RulePackError):
        manager.remove("../beta")


# ------------------------------------------------------------------------------------------ YARA Forge (faked)


def forge_release(zip_bytes: bytes, tier: str = "core", digest: str | None = None, url: str | None = None):
    name = f"yara-forge-rules-{tier}.zip"
    return {
        "tag_name": "20261129",
        "assets": [
            {"name": "yara-forge-log.txt", "size": 10,
             "browser_download_url": "https://github.com/YARAHQ/yara-forge/releases/download/20261129/yara-forge-log.txt"},
            {
                "name": name,
                "size": len(zip_bytes),
                "digest": digest if digest is not None else "sha256:" + hashlib.sha256(zip_bytes).hexdigest(),
                "browser_download_url": url
                or f"https://github.com/YARAHQ/yara-forge/releases/download/20261129/{name}",
            },
        ],
    }


class FakeFetch:
    def __init__(self, release: dict, payload: bytes) -> None:
        self.release, self.payload, self.urls = release, payload, []

    def __call__(self, url: str, max_bytes: int) -> bytes:
        self.urls.append(url)
        if url == rule_packs.YARA_FORGE_API:
            return json.dumps(self.release).encode()
        return self.payload


def test_download_yara_forge_with_fake_fetch(manager):
    payload = make_zip({"packages/core/yara-rules-core.yar": rule("Forge_Rule", HIGH_TOKEN, 85)})
    fetch = FakeFetch(forge_release(payload), payload)
    info = manager.download_yara_forge("core", fetch=fetch)
    assert info.name == "yara-forge-core" and info.version == "20261129"
    assert info.source_url.endswith("/yara-forge-rules-core.zip")
    assert info.archive_sha256 == hashlib.sha256(payload).hexdigest()
    assert "license" in info.license_note.lower()
    assert fetch.urls[0] == rule_packs.YARA_FORGE_API and len(fetch.urls) == 2


def test_download_yara_forge_rejects_bad_digest_url_and_tier(manager):
    payload = make_zip({"r.yar": rule("Forge_Rule", HIGH_TOKEN, 85)})
    with pytest.raises(RulePackError, match="mismatch"):
        manager.download_yara_forge(fetch=FakeFetch(forge_release(payload, digest="sha256:" + "0" * 64), payload))
    with pytest.raises(RulePackError, match="unexpected download URL"):
        manager.download_yara_forge(
            fetch=FakeFetch(forge_release(payload, url="https://evil.example/yara-forge-rules-core.zip"), payload)
        )
    with pytest.raises(RulePackError, match="not found"):
        manager.download_yara_forge("full", fetch=FakeFetch(forge_release(payload, tier="core"), payload))
    with pytest.raises(RulePackError, match="unknown YARA Forge tier"):
        manager.download_yara_forge("everything", fetch=FakeFetch({}, b""))
    assert manager.list_packs() == []


def test_https_fetch_refuses_plain_http():
    with pytest.raises(RulePackError, match="non-HTTPS"):
        rule_packs.https_fetch("http://example.invalid/x.zip", 100)


# ------------------------------------------------------------------------------------------ coverage warning


def test_coverage_warning():
    no_clam = [EngineStatus(name="yara", available=True), EngineStatus(name="clamav", available=False)]
    clam = [EngineStatus(name="clamav", available=True)]
    assert rule_packs.coverage_warning(no_clam, []) == rule_packs.COVERAGE_WARNING
    assert "Only built-in heuristics are active" in rule_packs.COVERAGE_WARNING
    assert rule_packs.coverage_warning(no_clam, [{"rule_count": 0}]) is not None
    assert rule_packs.coverage_warning(no_clam, [SimpleNamespace(rule_count=12)]) is None
    assert rule_packs.coverage_warning(no_clam, 1) is None
    assert rule_packs.coverage_warning(clam, []) is None
    assert rule_packs.coverage_warning([{"name": "clamav", "available": True}], None) is None


# ------------------------------------------------------------------------------------------ ClamAV database


def cvd_header(build: datetime, version: int = 27095, sigs: int = 2046327) -> bytes:
    human = build.strftime("%d %b %Y %H-%M +0000")
    text = f"ClamAV-VDB:{human}:{version}:{sigs}:90:deadbeef:sig:builder:{int(build.timestamp())}"
    return text.encode().ljust(512, b" ") + b"\x1f\x8b fake compressed body"


def test_parse_cvd_header_fields():
    build = datetime(2026, 11, 30, 9, 30, tzinfo=UTC)
    info = clamav_engine.parse_cvd_header(cvd_header(build), "daily.cvd")
    assert info.version == 27095 and info.signatures == 2046327 and info.build_time == build
    # Without the trailing epoch field the human date is used.
    info2 = clamav_engine.parse_cvd_header(b"ClamAV-VDB:16 Nov 2023 09-30 +0000:27000:5:90")
    assert info2.build_time == datetime(2023, 11, 16, 9, 30, tzinfo=UTC)
    assert clamav_engine.parse_cvd_header(b"PK\x03\x04 not a cvd") is None


def test_database_age_detail(tmp_path):
    now = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
    db = tmp_path / "database"
    db.mkdir()
    (db / "daily.cvd").write_bytes(cvd_header(now - timedelta(days=2), version=111))
    d, info, detail = clamav_engine.database_status(None, str(db), now=now)
    assert d == str(db) and info.version == 111
    assert "2 days old" in detail and "WARNING" not in detail
    (db / "daily.cld").write_bytes(cvd_header(now - timedelta(days=12), version=100))
    (db / "daily.cvd").write_bytes(cvd_header(now - timedelta(days=10), version=105))
    _d, info, detail = clamav_engine.database_status(None, str(db), now=now)
    assert info.version == 105 and "WARNING" in detail and "freshclam" in detail


def test_database_missing_and_available_detail(tmp_path, settings):
    tool = tmp_path / "ClamAV" / "clamscan.exe"
    tool.parent.mkdir()
    tool.write_bytes(b"not really an executable")
    (tool.parent / "database").mkdir()
    (tool.parent / "database" / "daily.cvd").write_bytes(cvd_header(datetime.now(UTC) - timedelta(days=30)))
    s = settings.model_copy(update={"enable_clamav": True, "tools": settings.tools.model_copy(
        update={"clamscan": str(tool)})})
    ok, version, detail = clamav_engine.ClamAVEngine(s).available()
    assert ok and version == "daily 27095"
    assert str(tool) in detail and "WARNING" in detail


def test_database_not_found(tmp_path, monkeypatch):
    monkeypatch.setattr(clamav_engine, "database_dir_candidates", lambda *_a: [tmp_path / "nowhere"])
    d, info, detail = clamav_engine.database_status("clamscan", "")
    assert d is None and info is None and "not found" in detail and "freshclam" in detail


def test_windows_install_locations_listed(monkeypatch):
    monkeypatch.setenv("ProgramFiles", r"C:\Program Files")
    locs = clamav_engine.windows_install_locations()
    assert r"C:\Program Files\ClamAV\clamscan.exe" in locs


def test_configured_database_dir_is_passed_to_clamscan(tmp_path, settings, monkeypatch):
    from tests.test_detection import make_ctx

    tool = tmp_path / "clamscan.exe"
    tool.write_bytes(b"x")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"inert")
    seen: dict[str, Any] = {}

    def fake_run(argv, ok_returncodes=(0,), **_kw):
        seen["argv"] = list(argv)
        return SimpleNamespace(stdout="", returncode=0)

    monkeypatch.setattr(clamav_engine, "run_tool", fake_run)
    s = settings.model_copy(update={
        "enable_clamav": True, "clamav_database_dir": str(tmp_path / "db"),
        "tools": settings.tools.model_copy(update={"clamscan": str(tool)})})
    assert clamav_engine.ClamAVEngine(s).run(make_ctx(b"inert", s, path=sample)) == []
    assert any(a.startswith("--database=") for a in seen["argv"])
    assert seen["argv"][-1] == str(sample.resolve())


# ------------------------------------------------------------------------------------------ CLI


@pytest.fixture
def cli_home(isolated_home):
    isolated_home.mkdir(parents=True, exist_ok=True)
    (isolated_home / "settings.json").write_text(
        Settings(ai_mode="off", enable_clamav=False).model_dump_json(), encoding="utf-8")
    return isolated_home


def run_cli(argv, capsys):
    from cleancore.cli import main

    code = main(argv)
    return code, capsys.readouterr().out


def test_cli_rules_install_list_remove(cli_home, tmp_path, capsys):
    z = tmp_path / "pack.zip"
    z.write_bytes(make_zip({"a.yar": rule("Cli_Rule", HIGH_TOKEN, 80)}))
    code, out = run_cli(["rules", "list"], capsys)
    assert code == 0 and "No rule packs installed" in out
    code, out = run_cli(["rules", "install", str(z), "--name", "clipack", "--source", "https://example.invalid/p.zip"],
                        capsys)
    assert code == 0 and "Installed rule pack clipack: 1 rules" in out and "compile check" in out
    code, out = run_cli(["rules", "list", "--compile"], capsys)
    assert code == 0 and "clipack: 1 rules" in out and "https://example.invalid/p.zip" in out
    code, out = run_cli(["analyze", str(_write(tmp_path / "s.bin", HIGH_TOKEN))], capsys)
    assert code == 0 and "malicious" in out.lower() and "YARA [clipack]: Cli_Rule" in out
    code, out = run_cli(["rules", "remove", "clipack"], capsys)
    assert code == 0 and "Removed" in out
    code, out = run_cli(["rules", "remove", "clipack"], capsys)
    assert code == 1


def _write(p: Path, data: bytes) -> Path:
    p.write_bytes(data)
    return p


def test_cli_rules_install_refuses_traversal(cli_home, tmp_path, capsys):
    z = tmp_path / "evil.zip"
    z.write_bytes(make_zip({"../evil.yar": rule("E", HIGH_TOKEN, 80)}))
    code, out = run_cli(["rules", "install", str(z), "--name", "evil"], capsys)
    assert code == 2 and "Refused" in out


def test_cli_update_yara_forge_uses_downloader(cli_home, capsys, monkeypatch):
    payload = make_zip({"packages/extended/yara-rules-extended.yar": rule("Forge_Ext", HIGH_TOKEN, 85)})
    fake = FakeFetch(forge_release(payload, tier="extended"), payload)
    monkeypatch.setattr(rule_packs, "https_fetch", fake)
    code, out = run_cli(["rules", "update-yara-forge", "--tier", "extended"], capsys)
    assert code == 0, out
    assert "yara-forge-extended" in out and "nothing is uploaded" in out
    assert len(fake.urls) == 2


def test_cli_update_yara_forge_failure(cli_home, capsys, monkeypatch):
    def boom(url, max_bytes):
        raise RulePackError("download failed: offline")

    monkeypatch.setattr(rule_packs, "https_fetch", boom)
    code, out = run_cli(["rules", "update-yara-forge"], capsys)
    assert code == 2 and "offline" in out


def test_cli_clamav_help(cli_home, capsys):
    code, out = run_cli(["clamav-help"], capsys)
    assert code == 0 and "https://www.clamav.net/downloads" in out and "freshclam" in out


# ------------------------------------------------------------------------------------------ UI


@pytest.fixture
def ui_state(tmp_path):
    from cleancore.ui.state import AppState
    from tests.test_ui import FakeService

    settings = Settings(output_dir=str(tmp_path / "out"), ai_mode="off", enable_clamav=False)
    return AppState(settings, service_factory=FakeService)


class FakePackManager:
    def __init__(self) -> None:
        self.packs: list[Any] = []
        self.downloads: list[str] = []
        self.installed: list[tuple[str, str]] = []
        self.removed: list[str] = []

    def list_packs(self):
        return list(self.packs)

    def _info(self, name: str) -> Any:
        return SimpleNamespace(name=name, rule_count=42, version="20261129", installed_at="2026-12-04T10:00:00",
                               source_url="https://github.com/x", archive_sha256="ab" * 32)

    def download_yara_forge(self, tier, progress=None):
        if progress:
            progress("downloading")
        self.downloads.append(tier)
        info = self._info(f"yara-forge-{tier}")
        self.packs.append(info)
        return info

    def install_from_zip(self, path, name, source_url=""):
        self.installed.append((str(path), name))
        info = self._info(name)
        self.packs.append(info)
        return info

    def compile_report(self, name):
        return SimpleNamespace(summary=lambda: f"{name}: 42 rules")

    def remove(self, name):
        self.removed.append(name)
        self.packs = [p for p in self.packs if p.name != name]
        return True


def test_settings_rule_pack_section(qtbot, ui_state, monkeypatch, tmp_path):
    from cleancore.ui import common
    from cleancore.ui.settings_page import SettingsPage, forge_confirm_text

    page = SettingsPage(ui_state)
    qtbot.addWidget(page)
    fake = FakePackManager()
    page.pack_manager_factory = lambda: fake
    page.refresh_packs()
    assert page.packs_table.rowCount() == 0
    assert "No rule packs installed" in page.packs_status.text()
    assert "core" in page.download_forge_btn.text()

    text = forge_confirm_text("core")
    assert "github.com/YARAHQ/yara-forge" in text and "Nothing is uploaded" in text and "license" in text

    prompts: list[str] = []
    monkeypatch.setattr(common, "confirm", lambda _p, _t, body: prompts.append(body) or False)
    page.download_yara_forge()
    assert prompts and fake.downloads == []  # declined: nothing downloaded

    monkeypatch.setattr(common, "confirm", lambda *a, **k: True)
    page.download_yara_forge()
    qtbot.waitUntil(lambda: page.packs_table.rowCount() == 1 and not page._packs_running, timeout=5000)
    assert fake.downloads == ["core"]
    assert page.packs_table.item(0, 0).text() == "yara-forge-core"
    assert "Installed yara-forge-core" in page.packs_status.text()

    page.install_pack(str(tmp_path / "My Rules (v2).zip"))
    qtbot.waitUntil(lambda: page.packs_table.rowCount() == 2 and not page._packs_running, timeout=5000)
    assert fake.installed[0][1] == "My-Rules-v2"

    page.packs_table.selectRow(0)
    page.remove_selected_pack()
    qtbot.waitUntil(lambda: page.packs_table.rowCount() == 1 and not page._packs_running, timeout=5000)
    assert fake.removed == ["yara-forge-core"]
    ui_state.wait_all()


def test_settings_rule_pack_toggle_saved(qtbot, ui_state):
    from cleancore.ui.settings_page import SettingsPage

    page = SettingsPage(ui_state)
    qtbot.addWidget(page)
    assert page.rule_packs_check.isChecked()
    page.rule_packs_check.setChecked(False)
    assert page.save()
    assert Settings.load().enable_rule_packs is False
    ui_state.wait_all()


def test_dashboard_coverage_warning(qtbot, ui_state, manager):
    from cleancore.ui.dashboard import DashboardPage

    dash = DashboardPage(ui_state)
    qtbot.addWidget(dash)
    qtbot.waitUntil(lambda: dash.coverage_banner.isVisibleTo(dash), timeout=5000)
    assert "Only built-in heuristics are active" in dash.coverage_banner.text()
    assert "0 installed" in dash.packs_label.text()
    manager.install_from_zip(make_zip({"a.yar": rule("Dash", HIGH_TOKEN, 80)}), "dashpack")
    ui_state.data_changed.emit()
    assert not dash.coverage_banner.isVisibleTo(dash)
    assert "1 installed, 1 rules" in dash.packs_label.text()
    ui_state.wait_all()
