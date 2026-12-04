"""Settings: output folder, trusted sources, tools, AI and sandbox. Save persists and rebuilds the service."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from cleancore.core.config import Settings, ToolPaths, data_home
from cleancore.ui import common
from cleancore.ui.common import label, make_table, page_header, selected_payload, set_rows
from cleancore.ui.state import AppState

log = logging.getLogger(__name__)

CLOUD_CONSENT_TEXT = (
    "I consent to sending a minimized evidence summary of analyzed files to the cloud AI provider configured "
    "above. This includes: file name, size, type and hashes; the verdict and risk score; finding titles, "
    "categories, severities, locations and short evidence values; engine names/versions; a PE structure "
    "summary (sections, imported DLL names, version info); and the recovery plan. Extracted strings are sent "
    "only if the box below is also checked. File contents and binaries are NEVER uploaded."
)

TOOL_FIELDS = [
    ("capa", "capa"),
    ("floss", "FLOSS"),
    ("diec", "Detect It Easy (diec)"),
    ("clamscan", "ClamAV (clamscan)"),
    ("ghidra_headless", "Ghidra analyzeHeadless"),
]


RULE_PACKS_INTRO = (
    "CleanCore ships only a few built-in rules. To recognize known malware, install a community YARA rule "
    "pack (or ClamAV). Packs are stored in {root}. Rules are compiled locally; nothing is uploaded."
)


def forge_confirm_text(tier: str) -> str:
    return (
        f"CleanCore will download the latest YARA Forge '{tier}' rule package:\n\n"
        "  - release information from https://api.github.com/repos/YARAHQ/yara-forge/releases/latest\n"
        f"  - the file yara-forge-rules-{tier}.zip from https://github.com/YARAHQ/yara-forge/releases "
        "(HTTPS only, size-capped, SHA-256 checked against the digest GitHub publishes)\n\n"
        "Nothing is uploaded: no files, hashes or analysis results leave this PC.\n\n"
        "The rules are written by many third-party authors and collected by YARA Forge (tool licensed "
        "GPL-3.0). Each rule keeps its author's license in its 'license' field; some sources restrict "
        "commercial use. You are responsible for complying with those terms. CleanCore does not "
        "redistribute these rules.\n\n"
        "Community rules can produce false positives; matches are reported with their score.\n\n"
        "Download now?"
    )


def _keyring_available() -> bool:
    try:
        import keyring  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


class SettingsPage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        inner = QWidget()
        inner.setObjectName("page")
        scroll.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(page_header("Settings", f"Stored in {Settings.path()}"))

        # Output
        g = QGroupBox("Output")
        form = QFormLayout(g)
        self.output_edit = QLineEdit()
        form.addRow("Output folder", self._with_browse(self.output_edit, directory=True))
        root.addWidget(g)

        # Trusted sources
        g = QGroupBox("Trusted source folders (vendor originals for verified rebuilds)")
        lay = QVBoxLayout(g)
        self.trusted_list = QListWidget()
        self.trusted_list.setMaximumHeight(120)
        lay.addWidget(self.trusted_list)
        row = QHBoxLayout()
        self.add_trusted_btn = QPushButton("Add folder…")
        self.add_trusted_btn.clicked.connect(self._add_trusted)
        self.remove_trusted_btn = QPushButton("Remove selected")
        self.remove_trusted_btn.clicked.connect(self._remove_trusted)
        row.addWidget(self.add_trusted_btn)
        row.addWidget(self.remove_trusted_btn)
        self.register_baseline_btn = QPushButton("Register known-good copies…")
        self.register_baseline_btn.setToolTip(
            "Store verified-clean copies of files in the evidence vault so damaged files can be rebuilt "
            "from them. Files with any detection are refused."
        )
        self.register_baseline_btn.clicked.connect(self._pick_baselines)
        row.addWidget(self.register_baseline_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.baseline_report = label("", "muted", selectable=True)
        self.baseline_report.setVisible(False)
        lay.addWidget(self.baseline_report)
        root.addWidget(g)

        # Engines / tools
        g = QGroupBox("Analysis tools")
        form = QFormLayout(g)
        self.tool_edits: dict[str, QLineEdit] = {}
        for key, title in TOOL_FIELDS:
            edit = QLineEdit()
            edit.setPlaceholderText("auto-detect from PATH")
            self.tool_edits[key] = edit
            form.addRow(title, self._with_browse(edit, directory=False))
        self.clamav_check = QCheckBox("Enable ClamAV")
        self.ghidra_check = QCheckBox("Enable Ghidra headless analysis (slow)")
        form.addRow(self.clamav_check)
        form.addRow(self.ghidra_check)
        root.addWidget(g)

        # Signature rule packs (third-party YARA rules the user installs)
        self._build_rule_packs(root)

        # AI
        g = QGroupBox("AI analyst (advisory only)")
        form = QFormLayout(g)
        self.ai_mode = QComboBox()
        self.ai_mode.addItem("Off", "off")
        self.ai_mode.addItem("Local (Ollama-compatible, stays on your network)", "local")
        self.ai_mode.addItem("Cloud (OpenAI-compatible, requires consent)", "cloud")
        form.addRow("AI mode", self.ai_mode)
        self.ollama_url = QLineEdit()
        self.ollama_model = QLineEdit()
        form.addRow("Local AI URL", self.ollama_url)
        form.addRow("Local model", self.ollama_model)
        self.cloud_url = QLineEdit()
        self.cloud_url.setPlaceholderText("https://api.example.com/v1")
        self.cloud_model = QLineEdit()
        form.addRow("Cloud base URL", self.cloud_url)
        form.addRow("Cloud model", self.cloud_model)
        self.cloud_consent = QCheckBox("I consent to sending evidence summaries to the cloud AI")
        form.addRow(self.cloud_consent)
        form.addRow(label(CLOUD_CONSENT_TEXT, "muted"))
        self.send_strings = QCheckBox("Also send extracted strings (truncated, may include URLs/paths/names)")
        form.addRow(self.send_strings)
        key_note = (
            "The API key is never stored in settings.json. Set the CLEANCORE_CLOUD_API_KEY environment "
            "variable"
            + (
                " or store it in Windows Credential Manager below."
                if _keyring_available()
                else ", or install the 'keyring' package to use Windows Credential Manager."
            )
        )
        form.addRow(label(key_note, "muted"))
        if _keyring_available():
            self.api_key_edit = QLineEdit()
            self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
            self.store_key_btn = QPushButton("Store key in Credential Manager")
            self.store_key_btn.clicked.connect(self._store_key)
            krow = QHBoxLayout()
            krow.addWidget(self.api_key_edit, 1)
            krow.addWidget(self.store_key_btn)
            form.addRow("Cloud API key", krow)
        root.addWidget(g)

        # Sandbox
        g = QGroupBox("Dynamic analysis sandbox (isolated VM only)")
        form = QFormLayout(g)
        self.sandbox_enabled = QCheckBox("Enable sandbox")
        self.vm_name = QLineEdit()
        self.vm_snapshot = QLineEdit()
        form.addRow(self.sandbox_enabled)
        form.addRow("VM name", self.vm_name)
        form.addRow("Clean snapshot", self.vm_snapshot)
        vbox_edit = QLineEdit()
        vbox_edit.setPlaceholderText("auto-detect VBoxManage")
        self.tool_edits["vboxmanage"] = vbox_edit
        form.addRow("VBoxManage", self._with_browse(vbox_edit, directory=False))
        self.guest_user = QLineEdit()
        form.addRow("Guest user", self.guest_user)
        self.guest_password_file = QLineEdit()
        self.guest_password_file.setPlaceholderText(
            "file containing the guest password (password not stored)"
        )
        form.addRow("Guest password file", self._with_browse(self.guest_password_file, directory=False))
        self.allow_internet = QCheckBox("Allow the VM internet access (NOT recommended; default is isolated)")
        form.addRow(self.allow_internet)
        self.check_sandbox_btn = QPushButton("Check sandbox isolation")
        self.check_sandbox_btn.clicked.connect(self.check_sandbox)
        form.addRow(self.check_sandbox_btn)
        self.sandbox_report = label("", "muted", selectable=True)
        form.addRow(self.sandbox_report)
        root.addWidget(g)

        row = QHBoxLayout()
        self.status = label("", "muted")
        row.addWidget(self.status, 1)
        self.revert_btn = QPushButton("Revert changes")
        self.revert_btn.clicked.connect(self.load)
        self.save_btn = QPushButton("Save settings")
        self.save_btn.setObjectName("primary")
        self.save_btn.clicked.connect(self.save)
        row.addWidget(self.revert_btn)
        row.addWidget(self.save_btn)
        root.addLayout(row)
        root.addStretch(1)

        self.ai_mode.currentIndexChanged.connect(self._sync_enabled)
        self.cloud_consent.toggled.connect(self._sync_enabled)
        self.sandbox_enabled.toggled.connect(self._sync_enabled)
        self.trusted_list.itemSelectionChanged.connect(self._sync_enabled)
        state.busy_changed.connect(lambda _b: self._sync_enabled())
        state.settings_changed.connect(lambda: self.output_edit.setText(state.settings.output_dir))
        self.load()

    # ---- signature rule packs -------------------------------------------------------------------------
    def _build_rule_packs(self, root: QVBoxLayout) -> None:
        from cleancore.detection.rule_packs import RulePackManager

        self.pack_manager_factory: Any = lambda: RulePackManager(data_home())
        self._packs_running = False
        g = QGroupBox("Signature rule packs")
        lay = QVBoxLayout(g)
        lay.addWidget(label(RULE_PACKS_INTRO.format(root=RulePackManager(data_home()).root), "muted"))
        self.rule_packs_check = QCheckBox("Use installed rule packs when scanning")
        lay.addWidget(self.rule_packs_check)
        self.packs_table = make_table(["Pack", "Rules", "Version", "Installed", "Source"])
        self.packs_table.setMaximumHeight(150)
        self.packs_table.itemSelectionChanged.connect(self._sync_enabled)
        lay.addWidget(self.packs_table)
        row = QHBoxLayout()
        self.download_forge_btn = QPushButton(f"Download YARA Forge ({self._forge_tier()}) rules…")
        self.download_forge_btn.clicked.connect(self.download_yara_forge)
        self.install_pack_btn = QPushButton("Install pack from zip…")
        self.install_pack_btn.clicked.connect(self._pick_pack_zip)
        self.remove_pack_btn = QPushButton("Remove")
        self.remove_pack_btn.clicked.connect(self.remove_selected_pack)
        for b in (self.download_forge_btn, self.install_pack_btn, self.remove_pack_btn):
            row.addWidget(b)
        row.addStretch(1)
        lay.addLayout(row)
        self.packs_status = label("", "muted", selectable=True)
        lay.addWidget(self.packs_status)
        root.addWidget(g)
        self.refresh_packs()

    def _forge_tier(self) -> str:
        tier = str(getattr(self.state.settings, "yara_forge_tier", "core") or "core").lower()
        return tier if tier in ("core", "extended", "full") else "core"

    def refresh_packs(self) -> None:
        try:
            packs = self.pack_manager_factory().list_packs()
        except Exception as exc:  # noqa: BLE001 - listing problems are shown, never fatal
            packs = []
            self.packs_status.setText(f"Could not list rule packs: {exc}")
        rows = [[p.name, p.rule_count, p.version or "", (p.installed_at or "")[:19], p.source_url or ""]
                for p in packs]
        set_rows(self.packs_table, rows, [p.name for p in packs])
        if not packs and not self._packs_running:
            self.packs_status.setText(
                "No rule packs installed: only built-in heuristics and CleanCore's own rules are active."
            )
        if hasattr(self, "save_btn"):
            self._sync_enabled()

    def _start_pack_task(self, message: str, work: Any) -> None:
        self._packs_running = True
        self.packs_status.setText(message)
        self._sync_enabled()
        self.state.run_task(
            work,
            self._pack_task_done,
            self._pack_task_failed,
            on_progress=lambda m, _p: self.packs_status.setText(m),
        )

    def _pack_task_done(self, message: str) -> None:
        self._packs_running = False
        self.refresh_packs()
        self.packs_status.setText(str(message))
        self._sync_enabled()
        self.state.data_changed.emit()  # lets the dashboard update its coverage banner

    def _pack_task_failed(self, message: str) -> None:
        self._packs_running = False
        self.refresh_packs()
        self.packs_status.setText(f"Rule pack operation failed: {message}")
        self._sync_enabled()

    @staticmethod
    def _installed_message(mgr: Any, info: Any) -> str:
        text = f"Installed {info.name}: {info.rule_count} rules (archive SHA-256 {info.archive_sha256})."
        try:
            text += " Compile check: " + mgr.compile_report(info.name).summary()
        except Exception as exc:  # noqa: BLE001 - informational
            text += f" Compile check failed: {exc}"
        return text

    def download_yara_forge(self) -> None:
        """Explicit user action: confirm, then download YARA Forge in a worker thread."""
        if self._packs_running:
            return
        tier = self._forge_tier()
        if not common.confirm(self, "Download YARA Forge rules", forge_confirm_text(tier)):
            return
        factory = self.pack_manager_factory

        def work(progress: Any) -> str:
            mgr = factory()
            info = mgr.download_yara_forge(tier, progress=lambda m: progress(m, 0))
            return self._installed_message(mgr, info) + f" Release {info.version}."

        self._start_pack_task(f"Downloading YARA Forge ({tier})…", work)

    def _pick_pack_zip(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Install rule pack from zip", "", "Zip archives (*.zip)")
        if path:
            self.install_pack(path)

    @staticmethod
    def pack_name_for(path: str) -> str:
        import re

        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(path).stem).strip("-._") or "rules"
        return stem[:64]

    def install_pack(self, path: str, name: str | None = None) -> None:
        if self._packs_running:
            return
        pack_name = name or self.pack_name_for(path)
        factory = self.pack_manager_factory

        def work(_p: Any) -> str:
            mgr = factory()
            info = mgr.install_from_zip(path, name=pack_name, source_url=Path(path).resolve().as_uri())
            return self._installed_message(mgr, info)

        self._start_pack_task(f"Installing {Path(path).name}…", work)

    def remove_selected_pack(self) -> None:
        name = selected_payload(self.packs_table)
        if not name or self._packs_running:
            return
        if not common.confirm(self, "Remove rule pack", f"Remove the rule pack '{name}' from this PC?"):
            return
        factory = self.pack_manager_factory

        def work(_p: Any) -> str:
            removed = factory().remove(name)
            return f"Removed {name}." if removed else f"{name} was not installed."

        self._start_pack_task(f"Removing {name}…", work)

    # ---- helpers --------------------------------------------------------------------------------------
    def _with_browse(self, edit: QLineEdit, directory: bool) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(edit, 1)
        btn = QPushButton("Browse…")

        def pick() -> None:
            if directory:
                path = QFileDialog.getExistingDirectory(self, "Choose folder", edit.text())
            else:
                path, _ = QFileDialog.getOpenFileName(self, "Choose executable", edit.text())
            if path:
                edit.setText(path)

        btn.clicked.connect(pick)
        lay.addWidget(btn)
        return w

    def _add_trusted(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Add trusted source folder")
        if folder:
            self.add_trusted_folder(folder)

    def add_trusted_folder(self, folder: str) -> None:
        existing = {self.trusted_list.item(i).text() for i in range(self.trusted_list.count())}
        if folder not in existing:
            self.trusted_list.addItem(folder)

    def _remove_trusted(self) -> None:
        for item in self.trusted_list.selectedItems():
            self.trusted_list.takeItem(self.trusted_list.row(item))
        self._sync_enabled()

    # ---- known-good baselines (evidence vault) --------------------------------------------------------
    def _pick_baselines(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Register known-good copies")
        if paths:
            self.register_baselines(paths)

    def register_baselines(self, paths: list[str]) -> None:
        """Register each file in the vault off the GUI thread; report per-file success or refusal."""
        service = self.state.service
        if service is None:
            common.notify(
                self, "Service unavailable", self.state.service_error or "Service not ready.", error=True
            )
            return
        if self.state.busy or not paths:
            return
        files = [str(p) for p in paths]

        def work(progress: Any) -> list[tuple[str, bool, str]]:
            from cleancore.core.policy import PolicyViolation

            results: list[tuple[str, bool, str]] = []
            for i, path in enumerate(files):
                progress(f"Checking {Path(path).name}", int(100 * i / max(len(files), 1)))
                try:
                    rec = service.vault.register(
                        path, note="registered from Settings", analyzer=service.analyzer
                    )
                except PolicyViolation as exc:
                    results.append((path, False, str(exc)))
                    continue
                except (OSError, ValueError) as exc:
                    results.append((path, False, f"could not be registered: {exc}"))
                    continue
                sha = str(getattr(rec, "sha256", "") or "")
                try:
                    service.audit.record("baseline_register", path=path, sha256=sha)
                except Exception:
                    log.exception("audit record for baseline registration failed")
                results.append((path, True, f"registered (SHA-256 {sha})"))
            return results

        self.baseline_report.setText(f"Registering {len(files)} file(s)…")
        self.baseline_report.setVisible(True)
        self.state.run_task(work, self._baselines_done, self._baselines_failed)

    @staticmethod
    def format_baselines(results: list[tuple[str, bool, str]]) -> str:
        ok = sum(1 for _p, success, _m in results if success)
        lines = [f"{ok} of {len(results)} file(s) registered as known-good copies."]
        for path, success, message in results:
            lines.append(f"{'OK' if success else 'REFUSED'}  {Path(path).name}: {message}")
        return "\n".join(lines)

    def _baselines_done(self, results: list[tuple[str, bool, str]]) -> None:
        self.baseline_report.setText(self.format_baselines(results))
        self.baseline_report.setVisible(True)

    def _baselines_failed(self, message: str) -> None:
        self.baseline_report.setText(f"Registration failed: {message}")
        self.baseline_report.setVisible(True)

    def _store_key(self) -> None:
        from cleancore.ai.cloud_provider import store_api_key

        key = self.api_key_edit.text().strip()
        if not key:
            common.notify(self, "API key", "Enter a key first.", error=True)
            return
        ok = store_api_key(key)
        self.api_key_edit.clear()
        common.notify(
            self,
            "API key",
            "Key stored in Windows Credential Manager."
            if ok
            else "Could not store the key in the credential store.",
            error=not ok,
        )

    def _sync_enabled(self) -> None:
        mode = self.ai_mode.currentData()
        for w in (self.ollama_url, self.ollama_model):
            w.setEnabled(mode == "local")
        for w in (self.cloud_url, self.cloud_model, self.cloud_consent):
            w.setEnabled(mode == "cloud")
        self.send_strings.setEnabled(mode == "cloud" and self.cloud_consent.isChecked())
        for w in (
            self.vm_name,
            self.vm_snapshot,
            self.guest_user,
            self.guest_password_file,
            self.allow_internet,
        ):
            w.setEnabled(self.sandbox_enabled.isChecked())
        self.remove_trusted_btn.setEnabled(bool(self.trusted_list.selectedItems()))
        self.save_btn.setEnabled(not self.state.busy)
        self.register_baseline_btn.setEnabled(self.state.service is not None and not self.state.busy)
        running = getattr(self, "_packs_running", False)
        if hasattr(self, "packs_table"):
            self.download_forge_btn.setEnabled(not running)
            self.install_pack_btn.setEnabled(not running)
            self.remove_pack_btn.setEnabled(not running and selected_payload(self.packs_table) is not None)

    # ---- load / save ----------------------------------------------------------------------------------
    def load(self) -> None:
        s = self.state.settings
        self.output_edit.setText(s.output_dir)
        self.trusted_list.clear()
        self.trusted_list.addItems(list(s.trusted_sources))
        for key, edit in self.tool_edits.items():
            edit.setText(getattr(s.tools, key, ""))
        self.clamav_check.setChecked(s.enable_clamav)
        self.ghidra_check.setChecked(s.enable_ghidra)
        self.rule_packs_check.setChecked(bool(getattr(s, "enable_rule_packs", True)))
        idx = self.ai_mode.findData((s.ai_mode or "off").lower())
        self.ai_mode.setCurrentIndex(max(0, idx))
        self.ollama_url.setText(s.ollama_url)
        self.ollama_model.setText(s.ollama_model)
        self.cloud_url.setText(s.cloud_base_url)
        self.cloud_model.setText(s.cloud_model)
        self.cloud_consent.setChecked(s.cloud_consent)
        self.send_strings.setChecked(s.cloud_send_strings)
        self.sandbox_enabled.setChecked(s.sandbox_enabled)
        self.vm_name.setText(s.sandbox_vm_name)
        self.vm_snapshot.setText(s.sandbox_snapshot)
        self.guest_user.setText(s.sandbox_guest_user)
        self.guest_password_file.setText(s.sandbox_guest_password_file)
        self.allow_internet.setChecked(s.sandbox_allow_internet)
        self.sandbox_report.setText("")
        self.status.setText("")
        self._sync_enabled()

    def collect(self) -> Settings:
        mode = self.ai_mode.currentData()
        consent = self.cloud_consent.isChecked()
        update = dict(  # noqa: C408 - keyword form reads like the Settings model
            output_dir=self.output_edit.text().strip() or Settings().output_dir,
            trusted_sources=[self.trusted_list.item(i).text() for i in range(self.trusted_list.count())],
            tools=ToolPaths(**{k: e.text().strip() for k, e in self.tool_edits.items()}).model_dump(),
            enable_clamav=self.clamav_check.isChecked(),
            enable_ghidra=self.ghidra_check.isChecked(),
            enable_rule_packs=self.rule_packs_check.isChecked(),
            ai_mode=mode,
            ollama_url=self.ollama_url.text().strip(),
            ollama_model=self.ollama_model.text().strip(),
            cloud_base_url=self.cloud_url.text().strip(),
            cloud_model=self.cloud_model.text().strip(),
            cloud_consent=consent,
            cloud_send_strings=consent and self.send_strings.isChecked(),
            sandbox_enabled=self.sandbox_enabled.isChecked(),
            sandbox_vm_name=self.vm_name.text().strip(),
            sandbox_snapshot=self.vm_snapshot.text().strip(),
            sandbox_guest_user=self.guest_user.text().strip(),
            sandbox_guest_password_file=self.guest_password_file.text().strip(),
            sandbox_allow_internet=self.allow_internet.isChecked(),
        )
        # Start from the current settings so fields this page does not edit are preserved.
        return Settings.model_validate({**self.state.settings.model_dump(), **update})

    def check_sandbox(self) -> None:
        """Run the sandbox isolation preflight (VBoxManage query only, nothing is executed) in a worker."""
        settings = self.collect()
        self.check_sandbox_btn.setEnabled(False)
        self.sandbox_report.setText("Checking sandbox isolation…")

        def work(_p: object) -> object:
            from cleancore.sandbox.manager import SandboxManager

            return SandboxManager(
                settings,
                vboxmanage=settings.tools.vboxmanage or None,
                guest_user=settings.sandbox_guest_user,
                guest_password_file=settings.sandbox_guest_password_file,
                allow_internet=settings.sandbox_allow_internet,
            ).preflight()

        self.state.run_task(work, self._sandbox_checked, self._sandbox_failed)

    def _sandbox_checked(self, report: object) -> None:
        self.check_sandbox_btn.setEnabled(True)
        self.sandbox_report.setText(self.format_isolation(report))

    def _sandbox_failed(self, message: str) -> None:
        self.check_sandbox_btn.setEnabled(True)
        self.sandbox_report.setText(f"Sandbox check failed: {message}")

    @staticmethod
    def format_isolation(report: object) -> str:
        allowed = bool(getattr(report, "allowed", False))
        lines = [
            (
                "ISOLATION OK - dynamic analysis allowed"
                if allowed
                else "NOT ALLOWED - dynamic analysis refused"
            )
            + f" (network: {getattr(report, 'network_mode', 'unknown')}, VM state: "
            f"{getattr(report, 'vm_state', '') or 'unknown'})"
        ]
        for c in getattr(report, "checks", []) or []:
            lines.append(f"{'PASS' if c.passed else 'FAIL'}  {c.name}: {c.detail}")
        for w in getattr(report, "warnings", []) or []:
            lines.append(f"WARNING  {w}")
        return "\n".join(lines)

    def validate(self, s: Settings) -> str | None:
        if s.ai_mode == "cloud":
            if not s.cloud_base_url.startswith("https://"):
                return "The cloud AI URL must start with https://."
            if not s.cloud_model:
                return "Enter the cloud model name."
        if s.ai_mode == "local":
            from cleancore.ai.local_provider import is_local_url

            if not is_local_url(s.ollama_url):
                return "The local AI URL must be a loopback or LAN address (e.g. http://127.0.0.1:11434)."
        if s.sandbox_enabled and not (s.sandbox_vm_name and s.sandbox_snapshot):
            return "The sandbox needs a VM name and a clean snapshot."
        return None

    def save(self) -> bool:
        if self.state.busy:
            return False
        settings = self.collect()
        problem = self.validate(settings)
        if problem:
            self.status.setText(problem)
            common.notify(self, "Settings not saved", problem, error=True)
            return False
        try:
            self.state.apply_settings(settings)
        except OSError as exc:
            common.notify(self, "Settings not saved", str(exc), error=True)
            return False
        if self.state.service_error:
            self.status.setText(f"Saved, but the service could not start: {self.state.service_error}")
        else:
            self.status.setText("Saved. Service restarted with the new settings.")
        return True
