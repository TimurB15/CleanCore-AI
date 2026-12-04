"""Optional dynamic analysis in a disposable VirtualBox VM.

Hard rules:
- NOTHING is ever executed on the host. The sample is only copied into the guest and started there
  through VirtualBox guest control. The only host process started is ``VBoxManage``.
- Dynamic analysis is refused unless ``settings.sandbox_enabled`` is true AND the isolation
  preflight passes: the VM and the clean snapshot exist, no shared folders, clipboard and
  drag-and-drop disabled, and every network adapter is none/null/intnet/hostonly (NAT, bridged,
  NAT network, generic and cloud adapters are refused unless ``allow_internet=True`` is passed
  explicitly by the caller).
- Isolation is checked again AFTER the clean snapshot is restored (a snapshot carries its own machine
  configuration) and the VM is never started if that second check fails.
- The VM is always powered off and restored to the clean snapshot after a run, also on errors.

Telemetry: only a guest process-list diff is implemented. Registry/file-system/network telemetry
need an in-guest agent that does not exist yet (see ``telemetry.py``).
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from cleancore.core.config import Settings
from cleancore.detection.external import ToolError, find_tool, run_tool
from cleancore.sandbox.telemetry import (
    SandboxTelemetry,
    diff_processes,
    empty_telemetry,
    parse_tasklist_csv,
)

VBOX_NAMES = ("VBoxManage", "VBoxManage.exe")
VBOX_DEFAULT_LOCATIONS = (r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",)

SAFE_NIC_TYPES = {"none", "null", "intnet", "hostonly", "hostonlynet"}
INTERNET_NIC_TYPES = {"nat", "natnetwork", "bridged", "generic", "cloud"}
_NIC_KEY = re.compile(r"^nic(\d+)$")

GUEST_DIR = r"C:\CleanCoreSample"
TASKLIST = r"C:\Windows\System32\tasklist.exe"
# Guest-side launchers per sample type. These run INSIDE the VM only.
GUEST_LAUNCHERS: dict[str, list[str]] = {
    ".exe": [],
    ".bat": [r"C:\Windows\System32\cmd.exe", "/c"],
    ".cmd": [r"C:\Windows\System32\cmd.exe", "/c"],
    ".ps1": [
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ],
    ".vbs": [r"C:\Windows\System32\wscript.exe"],
    ".js": [r"C:\Windows\System32\wscript.exe"],
    ".hta": [r"C:\Windows\System32\mshta.exe"],
    ".msi": [r"C:\Windows\System32\msiexec.exe", "/i"],
}

Runner = Callable[[list[str], float | None], subprocess.CompletedProcess[str]]


@dataclass
class IsolationCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class IsolationReport:
    vm_name: str
    snapshot: str
    allowed: bool
    network_mode: Literal["isolated", "restricted", "internet", "unknown"] = "unknown"
    checks: list[IsolationCheck] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    vm_state: str = ""

    @property
    def reasons(self) -> list[str]:
        return [f"{c.name}: {c.detail}" for c in self.checks if not c.passed]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["reasons"] = self.reasons
        return d


@dataclass
class SandboxRun:
    status: Literal["refused", "completed", "failed"]
    isolation: IsolationReport
    telemetry: SandboxTelemetry
    errors: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "isolation": self.isolation.to_dict(),
            "telemetry": self.telemetry.to_dict(),
            "errors": self.errors,
            "steps": self.steps,
        }


def parse_machinereadable(text: str) -> dict[str, str]:
    """Parse ``VBoxManage showvminfo --machinereadable`` (``key="value"`` / ``"key"="value"`` lines)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().strip('"')
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        if key:
            out[key] = value
    return out


def evaluate_isolation(
    info: dict[str, str], vm_name: str, snapshot: str, allow_internet: bool = False
) -> IsolationReport:
    """Pure function: turn parsed showvminfo output into an IsolationReport."""
    checks: list[IsolationCheck] = [IsolationCheck("vm_exists", True, vm_name)]
    warnings: list[str] = []

    snaps = {v for k, v in info.items() if k.startswith("SnapshotName")}
    if not snapshot:
        checks.append(IsolationCheck("snapshot", False, "no clean snapshot configured"))
    elif snapshot in snaps:
        checks.append(IsolationCheck("snapshot", True, snapshot))
    else:
        checks.append(IsolationCheck("snapshot", False, f"snapshot {snapshot!r} not found"))

    shared = sorted(v for k, v in info.items() if k.startswith("SharedFolderName"))
    checks.append(
        IsolationCheck(
            "shared_folders",
            not shared,
            "none" if not shared else "shared folders present: " + ", ".join(shared),
        )
    )

    clip = next((info[k] for k in ("clipboard", "clipboard_mode", "clipboardmode") if k in info), None)
    checks.append(
        IsolationCheck(
            "clipboard",
            clip == "disabled",
            f"clipboard mode is {clip!r}" if clip != "disabled" else "disabled",
        )
    )
    dnd = next((info[k] for k in ("draganddrop", "dnd", "drag_and_drop") if k in info), None)
    checks.append(
        IsolationCheck(
            "drag_and_drop",
            dnd == "disabled",
            f"drag and drop is {dnd!r}" if dnd != "disabled" else "disabled",
        )
    )

    nics = {int(m.group(1)): info[k].lower() for k in info if (m := _NIC_KEY.match(k))}
    bad = {i: t for i, t in nics.items() if t not in SAFE_NIC_TYPES}
    internet = {i: t for i, t in bad.items() if t in INTERNET_NIC_TYPES}
    unknown = {i: t for i, t in bad.items() if t not in INTERNET_NIC_TYPES}
    if unknown:
        checks.append(
            IsolationCheck(
                "network",
                False,
                "unrecognized adapter types: " + ", ".join(f"nic{i}={t}" for i, t in sorted(unknown.items())),
            )
        )
        mode: Literal["isolated", "restricted", "internet", "unknown"] = "unknown"
    elif internet and not allow_internet:
        checks.append(
            IsolationCheck(
                "network",
                False,
                "adapters reach the host network/internet: "
                + ", ".join(f"nic{i}={t}" for i, t in sorted(internet.items())),
            )
        )
        mode = "internet"
    elif internet:
        checks.append(IsolationCheck("network", True, "internet access explicitly allowed by the user"))
        warnings.append("The sample can reach the internet. It may contact real infrastructure.")
        mode = "internet"
    else:
        active = [t for t in nics.values() if t not in ("none", "null")]
        mode = "restricted" if active else "isolated"
        checks.append(
            IsolationCheck("network", True, f"{mode} ({', '.join(sorted(set(active))) or 'no adapters'})")
        )
        if any(t.startswith("hostonly") for t in active):
            warnings.append(
                "A host-only adapter lets the guest reach the host; keep host services firewalled."
            )

    if info.get("vrde") == "on":
        warnings.append("VRDE remote display is enabled.")
    if info.get("usb") == "on" or info.get("ehci") == "on" or info.get("xhci") == "on":
        warnings.append("USB controller enabled; make sure no host devices are passed through.")
    allowed = all(c.passed for c in checks)
    return IsolationReport(
        vm_name=vm_name,
        snapshot=snapshot,
        allowed=allowed,
        network_mode=mode,
        checks=checks,
        warnings=warnings,
        vm_state=info.get("VMState", ""),
    )


def _default_runner(argv: list[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
    return run_tool(argv, timeout=timeout)


class SandboxManager:
    def __init__(
        self,
        settings: Settings,
        *,
        vboxmanage: str | None = None,
        guest_user: str = "",
        guest_password_file: str = "",
        allow_internet: bool = False,
        runner: Runner | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self.vboxmanage = vboxmanage or find_tool("", VBOX_NAMES, VBOX_DEFAULT_LOCATIONS)
        self.guest_user = guest_user
        self.guest_password_file = guest_password_file
        self.allow_internet = allow_internet
        self._runner: Runner = runner or _default_runner
        self._sleep = sleep

    @property
    def vm(self) -> str:
        return self.settings.sandbox_vm_name

    def _vbox(self, *args: str, timeout: float | None = 120) -> subprocess.CompletedProcess[str]:
        if not self.vboxmanage:
            raise ToolError("VBoxManage not found")
        return self._runner([self.vboxmanage, *args], timeout)

    def _refusal(self, reason: str) -> IsolationReport:
        return IsolationReport(
            vm_name=self.vm,
            snapshot=self.settings.sandbox_snapshot,
            allowed=False,
            checks=[IsolationCheck("preflight", False, reason)],
        )

    def preflight(self) -> IsolationReport:
        if not self.settings.sandbox_enabled:
            return self._refusal("dynamic analysis is disabled in settings")
        if not self.vm:
            return self._refusal("no sandbox VM configured")
        if not self.vboxmanage:
            return self._refusal("VirtualBox (VBoxManage) not found")
        try:
            proc = self._vbox("showvminfo", self.vm, "--machinereadable", timeout=60)
        except ToolError as exc:
            report = self._refusal(f"VM not found or not accessible: {str(exc)[:300]}")
            report.checks[0].name = "vm_exists"
            return report
        return evaluate_isolation(
            parse_machinereadable(proc.stdout), self.vm, self.settings.sandbox_snapshot, self.allow_internet
        )

    def _post_restore_isolation(self) -> IsolationReport:
        """Re-read the VM configuration after a snapshot restore and evaluate isolation again."""
        try:
            proc = self._vbox("showvminfo", self.vm, "--machinereadable", timeout=60)
        except ToolError as exc:
            report = self._refusal(f"could not re-read VM configuration after restore: {str(exc)[:300]}")
            report.checks[0].name = "post_restore"
            return report
        return evaluate_isolation(
            parse_machinereadable(proc.stdout), self.vm, self.settings.sandbox_snapshot, self.allow_internet
        )

    # ---- guest control helpers (everything below runs INSIDE the VM) ----
    def _guest(self, sub: str, *args: str, timeout: float | None = 120) -> subprocess.CompletedProcess[str]:
        return self._vbox(
            "guestcontrol",
            self.vm,
            sub,
            "--username",
            self.guest_user,
            "--passwordfile",
            self.guest_password_file,
            *args,
            timeout=timeout,
        )

    def _tasklist(self) -> str:
        return self._guest(
            "run", "--timeout", "60000", "--wait-stdout", "--", TASKLIST, "/FO", "CSV", "/NH", timeout=90
        ).stdout

    def _wait_for_guest(self, boot_timeout: float) -> str:
        deadline = time.monotonic() + boot_timeout
        last: Exception | None = None
        while time.monotonic() < deadline:
            try:
                return self._tasklist()
            except ToolError as exc:
                last = exc
                self._sleep(5)
        raise ToolError(f"guest did not become ready within {boot_timeout:g} s: {last}")

    def _cleanup(self, steps: list[str], errors: list[str]) -> None:
        try:
            self._vbox("controlvm", self.vm, "poweroff", timeout=120)
            steps.append("powered off VM")
        except ToolError as exc:
            steps.append(f"poweroff: {str(exc)[:200]}")
        for attempt in range(5):
            try:
                self._vbox("snapshot", self.vm, "restore", self.settings.sandbox_snapshot, timeout=300)
                steps.append("restored clean snapshot")
                return
            except ToolError as exc:
                if attempt == 4:
                    errors.append(
                        f"could not restore clean snapshot: {str(exc)[:300]} - restore it manually!"
                    )
                self._sleep(2)

    def run(self, sample_path: str | Path, timeout: float = 120, boot_timeout: float = 300) -> SandboxRun:
        """Execute ``sample_path`` inside the isolated VM and return process-diff telemetry."""
        isolation = self.preflight()
        if not isolation.allowed:
            return SandboxRun(
                "refused", isolation, empty_telemetry("dynamic analysis refused"), errors=isolation.reasons
            )
        if not self.guest_user or not self.guest_password_file:
            isolation.allowed = False
            isolation.checks.append(
                IsolationCheck(
                    "guest_credentials", False, "guest user and password file are required for guest control"
                )
            )
            return SandboxRun(
                "refused", isolation, empty_telemetry("dynamic analysis refused"), errors=isolation.reasons
            )
        sample = Path(sample_path)
        ext = sample.suffix.lower()
        if ext not in GUEST_LAUNCHERS:
            return SandboxRun(
                "refused",
                isolation,
                empty_telemetry("unsupported sample type"),
                errors=[f"unsupported sample type {ext or '(none)'} for dynamic analysis"],
            )
        if not sample.is_file():
            return SandboxRun(
                "refused", isolation, empty_telemetry("sample missing"), errors=["sample file not found"]
            )

        steps: list[str] = []
        errors: list[str] = []
        telemetry = empty_telemetry("run did not reach the telemetry stage")
        status: Literal["refused", "completed", "failed"] = "failed"
        guest_sample = f"{GUEST_DIR}\\sample{ext}"
        try:
            if isolation.vm_state in ("running", "paused", "stuck"):
                self._vbox("controlvm", self.vm, "poweroff", timeout=120)
                steps.append("powered off running VM")
            self._vbox("snapshot", self.vm, "restore", self.settings.sandbox_snapshot, timeout=300)
            steps.append("restored clean snapshot")
            # Restoring a snapshot also restores the machine configuration stored in it (network adapters,
            # shared folders, clipboard, drag and drop). The preflight above checked the configuration
            # BEFORE the restore, so isolation must be verified again on the restored machine.
            post = self._post_restore_isolation()
            if not post.allowed:
                isolation = post
                errors.extend(f"after snapshot restore: {r}" for r in post.reasons)
                steps.append("isolation check after snapshot restore failed; VM not started")
                status = "refused"
                telemetry = empty_telemetry("dynamic analysis refused: snapshot configuration is not isolated")
                return SandboxRun(status, isolation, telemetry, errors=errors, steps=steps)
            isolation = post
            steps.append("re-verified isolation on the restored snapshot")
            self._vbox("startvm", self.vm, "--type", "headless", timeout=300)
            steps.append("started VM headless")
            before_text = self._wait_for_guest(boot_timeout)
            steps.append("guest ready; captured baseline process list")
            self._guest("mkdir", "--parents", GUEST_DIR, timeout=60)
            # rename to a fixed name before starting it, so the original (possibly hostile) file
            # name is never part of a guest command line that a guest shell might parse
            self._guest("copyto", "--target-directory", GUEST_DIR, str(sample.resolve()), timeout=300)
            src_name = f"{GUEST_DIR}\\{sample.name}"
            if sample.name != f"sample{ext}":
                self._guest("mv", src_name, guest_sample, timeout=60)
            steps.append("copied sample into guest")
            self._guest("start", "--", *GUEST_LAUNCHERS[ext], guest_sample, timeout=60)
            steps.append(f"started sample in guest; observing for {timeout:g} s")
            self._sleep(timeout)
            after_text = self._tasklist()
            steps.append("captured process list after execution")
            telemetry = SandboxTelemetry(
                processes=diff_processes(parse_tasklist_csv(before_text), parse_tasklist_csv(after_text))
            )
            status = "completed"
        except ToolError as exc:
            errors.append(str(exc)[:500])
        finally:
            self._cleanup(steps, errors)
        return SandboxRun(status, isolation, telemetry, errors=errors, steps=steps)
