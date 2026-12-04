"""User settings and data locations."""

from __future__ import annotations

import json
import os
from pathlib import Path

from pydantic import BaseModel, Field


def data_home() -> Path:
    override = os.environ.get("CLEANCORE_HOME")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "CleanCoreAI"


class ToolPaths(BaseModel):
    capa: str = ""
    floss: str = ""
    diec: str = ""
    clamscan: str = ""
    ghidra_headless: str = ""
    vboxmanage: str = ""


class Settings(BaseModel):
    output_dir: str = Field(default_factory=lambda: str(Path.home() / "Documents" / "CleanCore Output"))
    trusted_sources: list[str] = Field(default_factory=list)
    """Folders holding vendor-original software (installed copies, extracted installers, backups)."""
    tools: ToolPaths = Field(default_factory=ToolPaths)
    enable_ghidra: bool = False
    enable_clamav: bool = True
    clamav_database_dir: str = ""
    """Optional ClamAV signature database folder (auto-detected next to clamscan when empty)."""
    enable_rule_packs: bool = True
    """Use third-party YARA rule packs installed under <data home>/rules/packs (user-downloaded)."""
    yara_forge_tier: str = "core"  # "core" | "extended" | "full" - default for the YARA Forge download
    ai_mode: str = "local"  # "off" | "local" | "cloud"
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1:8b"
    cloud_base_url: str = ""
    cloud_model: str = ""
    cloud_consent: bool = False
    cloud_send_strings: bool = False
    sandbox_vm_name: str = ""
    sandbox_snapshot: str = ""
    sandbox_enabled: bool = False
    sandbox_guest_user: str = ""
    sandbox_guest_password_file: str = ""
    """Path to a file holding the guest password (never stored in settings.json)."""
    sandbox_allow_internet: bool = False

    @classmethod
    def path(cls) -> Path:
        return data_home() / "settings.json"

    @classmethod
    def load(cls) -> Settings:
        p = cls.path()
        if p.exists():
            try:
                return cls.model_validate(json.loads(p.read_text(encoding="utf-8")))
            except (ValueError, OSError):
                pass
        return cls()

    def save(self) -> None:
        p = self.path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.model_dump_json(indent=2), encoding="utf-8")
