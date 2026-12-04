# CleanCore AI

**Give it an infected file — get the same file back, clean. Or an honest explanation of why that isn't safe.**

CleanCore AI is an open-source Windows desktop application for malware analysis and
**verifiable** safe recovery. Unlike an antivirus that deletes or quarantines files, CleanCore tries
to *preserve the legitimate software* by removing only the malicious part — and it only hands you a
cleaned file when the repair can be proven.

> ⚠️ CleanCore is a research/analysis tool, not a replacement for an antivirus. "No threat detected" is
> never a guarantee. Read [docs/RECOVERY_POLICY.md](docs/RECOVERY_POLICY.md).

## What it can clean (with proof)

| Situation | How the clean file is produced | Proof before you get it |
|---|---|---|
| Signed program with a payload appended after its signature | Payload cut off | Authenticode signature valid again + clean re-scan |
| Program infected by a "prepender" (malware wrapped around the original) | Original program carved out | Original's signature valid (otherwise needs your approval) |
| Infected program with a trusted original available | Restored from your baseline vault or a trusted source folder | Hash / signature + same product identity |
| Office document with malicious macros / remote-template injection | Macros, ActiveX and external template links removed | Package consistency + clean re-scan |
| PDF with JavaScript / auto-launch actions | Active content disarmed in place (byte-length preserving) | xref intact + clean re-scan |
| ZIP archive containing malicious files | Malicious members dropped, others copied byte-for-byte | CRC checks + clean re-scan |

When malicious code is woven into a program's own code and no trusted original exists, CleanCore
**refuses** to "repair" it (UNRECOVERABLE) instead of guessing. The original is always preserved in
quarantine and never modified.

## Features
- Drag-and-drop **Analyze & Clean** flow with outcome cards: *Cleaned & verified*, *Needs your
  approval*, *Not recoverable*, *No threat detected*.
- Unified findings from: PE analysis (pefile), Authenticode (WinVerifyTrust, offline), LIEF, YARA-X
  rules, archive & Office/PDF inspection, string/IOC extraction, and optional **capa**, **FLOSS**,
  **Detect It Easy**, **Ghidra** and **ClamAV** adapters.
- Packing, obfuscation, missing signatures and suspicious imports are treated as *indicators*, never as
  proof of malware.
- **Hybrid AI analyst**: local (Ollama-compatible) or cloud (OpenAI-compatible, explicit consent,
  metadata only). AI explains and correlates findings — it can never authorize a modification.
- Protected quarantine, history database, tamper-evident audit log, HTML/JSON reports and recovery
  manifests with before/after hashes.
- Optional dynamic analysis only inside a verified-isolated disposable VirtualBox VM.

## Quick start
Download the Windows build from [Releases](https://github.com/TimurB15/CleanCore-AI/releases) (see [release notes](docs/RELEASE_NOTES_0.1.0.md)), or run from source:

```powershell
git clone https://github.com/TimurB15/CleanCore-AI
cd CleanCore-AI
.\scripts\setup_dev.ps1
& "$env:USERPROFILE\.venvs\cleancore\Scripts\python.exe" -m cleancore
```
Command line:
```powershell
cleancore clean C:\path\to\infected.exe -o C:\Cleaned
```
Full instructions: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Documentation
- [Architecture](docs/ARCHITECTURE.md) · [ADR 0001](docs/adr/0001-architecture-decisions.md)
- [Recovery policy](docs/RECOVERY_POLICY.md) · [Threat model](docs/THREAT_MODEL.md) · [Privacy](docs/PRIVACY.md)
- [Upstream repository research](docs/REPOSITORY_RESEARCH.md) · [Dependencies & licenses](docs/DEPENDENCIES.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Releasing](docs/RELEASING.md) · [Changelog](CHANGELOG.md)

## Status & limitations
Version 0.1.0 (MVP). See [CHANGELOG.md](CHANGELOG.md) for exactly what is implemented and tested.
Known limits: no system-wide disinfection, no memory/kernel threats, legacy binary Office (.doc/.xls)
macro removal is not supported yet, sandbox telemetry is limited to process lists.

## License
MIT. Third-party tools are not bundled; see [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
