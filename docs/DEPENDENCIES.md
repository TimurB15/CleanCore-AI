# Dependency & License Inventory

## Bundled Python dependencies (installed from PyPI, pinned in requirements.txt)
| Package | License | Purpose | Redistribution in Windows build |
|---|---|---|---|
| PySide6 | LGPL-3.0 / GPL (Qt) | Desktop UI | Allowed under LGPL with dynamic linking (PyInstaller one-folder build keeps Qt as replaceable DLLs) |
| SQLAlchemy | MIT | Storage | Yes |
| pydantic | MIT | Models | Yes |
| pefile | MIT | PE parsing | Yes |
| olefile | BSD-2-Clause | VBA project parsing | Yes |
| yara-x | BSD-3-Clause | Rule engine | Yes |
| LIEF | Apache-2.0 | Binary parsing | Yes (NOTICE retained) |

## External tools (NOT bundled; user installs from official sources)
| Tool | License | Notes |
|---|---|---|
| capa | Apache-2.0 | `capa.exe` release |
| FLOSS | Apache-2.0 | `floss.exe` release |
| Detect It Easy | MIT | `diec.exe` |
| Ghidra | Apache-2.0 | Requires JDK 21+ |
| ClamAV | GPL-2.0 | Subprocess only, never linked; signatures not redistributed |
| Ollama | MIT | Optional local AI server |

## YARA rules
Only original CleanCore rules (MIT) ship in `src/cleancore/detection/rules`. Users may add their own
rules in `%LOCALAPPDATA%\CleanCoreAI\rules`.

### Third-party rule packs (NOT bundled; downloaded by the user)
| Source | License | Notes |
|---|---|---|
| YARA Forge (`YARAHQ/yara-forge`) | Tool: GPL-3.0; each rule keeps its original license in its `license` meta | Weekly GitHub release assets `yara-forge-rules-core.zip` / `-extended.zip` / `-full.zip` (plus `yara-forge-log.txt`, `yara-forge-rule-issues.yml`). Rules collected from 45+ public repositories; sources with redistribution-restrictive licenses (e.g. Elastic License v2) are excluded upstream. Downloaded only on explicit user action (`cleancore rules update-yara-forge` / Settings button). |
| Any zip of `.yar`/`.yara` files (e.g. signature-base) | Set by the rule author (signature-base: Detection Rule License 1.1) | Installed with `cleancore rules install`. |

CleanCore never ships, mirrors or re-uploads these rules. Packs are stored per user in
`%LOCALAPPDATA%\CleanCoreAI\rules\packs\<name>` with a `pack.json` (source URL, version, archive SHA-256,
license note). Users are responsible for complying with the rule authors' license terms.

An SBOM (CycloneDX JSON) is generated for every build and attached to each GitHub Release (`sbom.cdx.json`).
The Windows build also ships transitive packages of the above (e.g. shiboken6, pydantic-core, typing-extensions,
greenlet), all under permissive or LGPL licenses compatible with redistribution in a one-folder build.
