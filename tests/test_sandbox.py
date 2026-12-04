"""Sandbox preflight / refusal tests. VBoxManage is never really called: a fake runner is injected."""

from __future__ import annotations

import subprocess

import pytest

from cleancore.detection.external import ToolError
from cleancore.sandbox import manager as sm
from cleancore.sandbox.telemetry import NOT_COLLECTED_REASON, diff_processes, parse_tasklist_csv

VBOX = "C:\\VBox\\VBoxManage.exe"

GOOD_VMINFO = """name="CleanCoreSandbox"
UUID="0b1c2d3e-0000-0000-0000-000000000000"
VMState="poweroff"
nic1="intnet"
nic2="none"
nic3="none"
clipboard="disabled"
draganddrop="disabled"
usb="off"
vrde="off"
SnapshotName="clean"
SnapshotUUID="11111111-0000-0000-0000-000000000000"
SnapshotName-1="clean-2"
CurrentSnapshotName="clean"
"""


def make_settings(settings, **kw):
    base = {"sandbox_enabled": True, "sandbox_vm_name": "CleanCoreSandbox", "sandbox_snapshot": "clean"}
    base.update(kw)
    return settings.model_copy(update=base)


class FakeVBox:
    def __init__(self, vminfo: str = GOOD_VMINFO, fail_on: set[str] | None = None, missing_vm: bool = False):
        self.vminfo = vminfo
        self.fail_on = fail_on or set()
        self.missing_vm = missing_vm
        self.calls: list[list[str]] = []
        self.tasklists = 0

    def __call__(self, argv: list[str], timeout):
        self.calls.append(list(argv))
        assert argv[0] == VBOX, "only VBoxManage may ever be executed on the host"
        sub = argv[1]
        key = argv[3] if sub == "guestcontrol" else sub
        if key in self.fail_on:
            raise ToolError(f"fake failure in {key}")
        out = ""
        if sub == "showvminfo":
            if self.missing_vm:
                raise ToolError("Could not find a registered machine named 'CleanCoreSandbox'", returncode=1)
            out = self.vminfo
        elif sub == "guestcontrol" and argv[3] == "run":
            self.tasklists += 1
            out = '"System","4","Services","0","100 K"\r\n"explorer.exe","1000","Console","1","50,000 K"\r\n'
            if self.tasklists > 1:
                out += '"sample.exe","2222","Console","1","9,000 K"\r\n'
                out += '"evil-child.exe","2223","Console","1","1 K"\r\n'
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")


def manager(settings, fake: FakeVBox, **kw) -> sm.SandboxManager:
    return sm.SandboxManager(settings, vboxmanage=VBOX, runner=fake, sleep=lambda s: None, **kw)


def test_parse_machinereadable():
    info = sm.parse_machinereadable(GOOD_VMINFO + '"SATA-0-0"="C:\\vm.vdi"\nmemory=2048\n')
    assert info["nic1"] == "intnet"
    assert info["SATA-0-0"] == "C:\\vm.vdi"
    assert info["memory"] == "2048"


def test_preflight_good_config_allowed(settings):
    report = manager(make_settings(settings), FakeVBox()).preflight()
    assert report.allowed, report.reasons
    assert report.network_mode == "restricted"
    assert {c.name for c in report.checks} >= {
        "vm_exists",
        "snapshot",
        "shared_folders",
        "clipboard",
        "drag_and_drop",
        "network",
    }


def test_preflight_no_nics_is_isolated(settings):
    info = GOOD_VMINFO.replace('nic1="intnet"', 'nic1="none"')
    report = manager(make_settings(settings), FakeVBox(info)).preflight()
    assert report.allowed and report.network_mode == "isolated"


def test_refused_when_disabled(settings):
    fake = FakeVBox()
    report = manager(make_settings(settings, sandbox_enabled=False), fake).preflight()
    assert not report.allowed
    assert "disabled" in report.reasons[0]
    assert fake.calls == []


def test_refused_when_vboxmanage_missing(settings, monkeypatch):
    monkeypatch.setattr(sm, "find_tool", lambda *a, **k: None)
    report = sm.SandboxManager(make_settings(settings)).preflight()
    assert not report.allowed and "VBoxManage" in report.reasons[0]


def test_refused_when_vm_missing(settings):
    report = manager(make_settings(settings), FakeVBox(missing_vm=True)).preflight()
    assert not report.allowed
    assert report.checks[0].name == "vm_exists"


@pytest.mark.parametrize(
    ("mutation", "failed_check"),
    [
        (
            lambda t: t.replace('SnapshotName="clean"', 'SnapshotName="other"').replace(
                'CurrentSnapshotName="clean"', ""
            ),
            "snapshot",
        ),
        (
            lambda t: (
                t + 'SharedFolderNameMachineMapping1="host_c"\nSharedFolderPathMachineMapping1="C:\\\\"\n'
            ),
            "shared_folders",
        ),
        (lambda t: t + 'SharedFolderNameTransientMapping1="tmp"\n', "shared_folders"),
        (lambda t: t.replace('clipboard="disabled"', 'clipboard="bidirectional"'), "clipboard"),
        (lambda t: t.replace('clipboard="disabled"\n', ""), "clipboard"),
        (lambda t: t.replace('draganddrop="disabled"', 'draganddrop="hosttoguest"'), "drag_and_drop"),
        (lambda t: t.replace('nic1="intnet"', 'nic1="nat"'), "network"),
        (lambda t: t.replace('nic2="none"', 'nic2="bridged"'), "network"),
        (lambda t: t.replace('nic1="intnet"', 'nic1="natnetwork"'), "network"),
        (lambda t: t.replace('nic1="intnet"', 'nic1="somethingnew"'), "network"),
    ],
)
def test_preflight_refusals(settings, mutation, failed_check):
    report = manager(make_settings(settings), FakeVBox(mutation(GOOD_VMINFO))).preflight()
    assert not report.allowed
    failed = [c.name for c in report.checks if not c.passed]
    assert failed == [failed_check], report.reasons


def test_missing_snapshot_setting_refused(settings):
    report = manager(make_settings(settings, sandbox_snapshot=""), FakeVBox()).preflight()
    assert not report.allowed and any("snapshot" in r for r in report.reasons)


def test_nat_allowed_only_explicitly(settings):
    info = GOOD_VMINFO.replace('nic1="intnet"', 'nic1="nat"')
    report = manager(make_settings(settings), FakeVBox(info), allow_internet=True).preflight()
    assert report.allowed
    assert report.network_mode == "internet"
    assert any("internet" in w for w in report.warnings)


def test_run_refused_paths(settings, tmp_path):
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ inert")
    fake = FakeVBox(GOOD_VMINFO.replace('clipboard="disabled"', 'clipboard="bidirectional"'))
    res = manager(make_settings(settings), fake, guest_user="u", guest_password_file="pw").run(sample)
    assert res.status == "refused"
    assert [c[1] for c in fake.calls] == ["showvminfo"]  # nothing started

    fake = FakeVBox()
    res = manager(make_settings(settings), fake).run(sample)  # no guest credentials
    assert res.status == "refused" and any("guest" in e for e in res.errors)
    assert [c[1] for c in fake.calls] == ["showvminfo"]

    odd = tmp_path / "s.xyz"
    odd.write_bytes(b"inert")
    res = manager(make_settings(settings), FakeVBox(), guest_user="u", guest_password_file="pw").run(odd)
    assert res.status == "refused"


def test_run_happy_path_only_uses_guest_control(settings, tmp_path):
    sample = tmp_path / "weird name.exe"
    sample.write_bytes(b"MZ inert test data")
    fake = FakeVBox()
    res = manager(make_settings(settings), fake, guest_user="analyst", guest_password_file="C:\\pw.txt").run(
        sample, timeout=1
    )
    assert res.status == "completed", res.errors
    subs = [c[1] if c[1] != "guestcontrol" else f"guestcontrol:{c[3]}" for c in fake.calls]
    assert subs[0] == "showvminfo"
    assert subs[1:4] == ["snapshot", "showvminfo", "startvm"]  # isolation re-checked after restore
    assert "guestcontrol:copyto" in subs and "guestcontrol:start" in subs
    assert subs[-2:] == ["controlvm", "snapshot"]  # always powered off and restored
    for c in fake.calls:
        if c[1] == "guestcontrol":
            assert "--passwordfile" in c and "--password" not in c
    start = next(c for c in fake.calls if c[1] == "guestcontrol" and c[3] == "start")
    assert start[-1] == "C:\\CleanCoreSample\\sample.exe"
    new = {p.name for p in res.telemetry.processes.new}
    assert new == {"sample.exe", "evil-child.exe"}
    d = res.to_dict()
    for k in ("registry", "filesystem", "network"):
        assert d["telemetry"][k]["status"] == "not_collected"
        assert d["telemetry"][k]["reason"] == NOT_COLLECTED_REASON


def test_run_failure_still_restores_snapshot(settings, tmp_path):
    sample = tmp_path / "s.ps1"
    sample.write_bytes(b"Write-Output 'inert'")
    fake = FakeVBox(fail_on={"copyto"})
    res = manager(make_settings(settings), fake, guest_user="u", guest_password_file="pw").run(sample)
    assert res.status == "failed"
    assert res.telemetry.processes.collected is False
    assert fake.calls[-1][1:3] == ["snapshot", "CleanCoreSandbox"] and fake.calls[-1][3] == "restore"


def test_tasklist_parse_and_diff():
    before = parse_tasklist_csv(
        '"Image Name","PID","Session Name","Session#","Mem Usage"\n'
        '"a.exe","1","Console","1","1 K"\n"b.exe","2","Console","1","1 K"\ngarbage\n'
    )
    after = parse_tasklist_csv('"a.exe","1","Console","1","1 K"\n"c.exe","3","Console","1","1 K"\n')
    assert [p.name for p in before] == ["a.exe", "b.exe"]
    diff = diff_processes(before, after)
    assert [p.name for p in diff.new] == ["c.exe"]
    assert [p.name for p in diff.exited] == ["b.exe"]
    assert diff.collected


class SnapshotConfigVBox(FakeVBox):
    """The current machine config is isolated, but the clean snapshot carries a non-isolated config."""

    def __init__(self, snapshot_vminfo: str, **kw):
        super().__init__(**kw)
        self.snapshot_vminfo = snapshot_vminfo

    def __call__(self, argv, timeout):
        if argv[1] == "snapshot" and argv[3] == "restore":
            self.vminfo = self.snapshot_vminfo  # restoring a snapshot restores its machine configuration
        return super().__call__(argv, timeout)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda t: t.replace('nic1="intnet"', 'nic1="nat"'),
        lambda t: t + 'SharedFolderNameMachineMapping1="host_c"\n',
        lambda t: t.replace('clipboard="disabled"', 'clipboard="bidirectional"'),
        lambda t: t.replace('draganddrop="disabled"', 'draganddrop="bidirectional"'),
    ],
)
def test_run_rechecks_isolation_after_snapshot_restore(settings, tmp_path, mutation):
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ inert")
    fake = SnapshotConfigVBox(mutation(GOOD_VMINFO))
    res = manager(make_settings(settings), fake, guest_user="u", guest_password_file="pw").run(sample, timeout=1)
    assert res.status == "refused"
    assert not res.isolation.allowed
    assert any("after snapshot restore" in e for e in res.errors)
    subs = [c[1] for c in fake.calls]
    assert "startvm" not in subs and "guestcontrol" not in subs  # never started
    assert subs[:3] == ["showvminfo", "snapshot", "showvminfo"]
    assert fake.calls[-1][1] == "snapshot" and fake.calls[-1][3] == "restore"  # cleanup still ran


def test_run_refused_when_post_restore_showvminfo_fails(settings, tmp_path):
    sample = tmp_path / "s.exe"
    sample.write_bytes(b"MZ inert")

    class FailSecondInfo(FakeVBox):
        n = 0

        def __call__(self, argv, timeout):
            if argv[1] == "showvminfo":
                self.n += 1
                if self.n == 2:
                    self.calls.append(list(argv))
                    raise ToolError("vbox broke")
            return super().__call__(argv, timeout)

    fake = FailSecondInfo()
    res = manager(make_settings(settings), fake, guest_user="u", guest_password_file="pw").run(sample, timeout=1)
    assert res.status == "refused"
    assert "startvm" not in [c[1] for c in fake.calls]
