# CleanCore AI 0.1.0 — Initial MVP

**Give it an infected file — get the same file back, clean. Or an honest explanation of why that isn't safe.**

CleanCore AI is an open-source Windows desktop application for malware analysis and *verifiable*
safe recovery. Instead of deleting or quarantining a whole file, it tries to remove only the malicious
part — and it only gives you a cleaned file when the repair can be proven. The original is always kept,
unmodified, in quarantine.

> CleanCore is a research/analysis tool, not a replacement for an antivirus. "No threat detected" is
> never a guarantee.

## What it does
- Analyzes a file with every available engine (PE/Authenticode, LIEF, YARA-X, archive/Office/PDF
  inspection, strings/IOCs, and optional capa, FLOSS, Detect It Easy, Ghidra, ClamAV).
- Decides an outcome: **Cleaned & verified**, **Needs your approval**, **Not recoverable**, or
  **No threat detected**.
- Can clean, with proof: signed programs with appended payloads, prepender-infected programs,
  programs with a trusted original (baseline vault or trusted source folder), Office documents with
  malicious macros/external templates, PDFs with JavaScript/auto-actions, and ZIP archives with
  malicious members.
- Refuses to guess: if malicious code is mixed into a program's own code and no trusted original
  exists, the file is reported as *Not recoverable*.
- Writes HTML/JSON reports and a recovery manifest with before/after hashes; every action goes to a
  tamper-evident audit log.
- Optional AI analyst (local Ollama or cloud with explicit consent, metadata only) explains results;
  it can never authorize a modification.

See the [CHANGELOG](../CHANGELOG.md) for exactly what is implemented and tested in this release.

## Install from the release zip
Requirements: Windows 10/11 x64. No Python installation is needed.

1. Download `CleanCoreAI-v0.1.0-win64.zip` and `SHA256SUMS.txt` from the
   [release page](https://github.com/TimurB15/CleanCore-AI/releases/tag/v0.1.0).
2. Verify the download (below).
3. Extract the zip to a folder you own, e.g. `%LOCALAPPDATA%\Programs\CleanCoreAI`.
   Keep the folder structure intact (the `_internal` folder must stay next to the exe).
4. Run `CleanCoreAI\CleanCoreAI.exe`.

The executable is not code-signed in 0.1.0, so Windows SmartScreen may warn on first start. Verify the
hash and attestation first, then choose *More info → Run anyway*.

Optional external engines (capa, FLOSS, Detect It Easy, ClamAV, Ghidra) are **not bundled**; install
them from their official sources and set their paths in Settings. See
[DEPENDENCIES.md](DEPENDENCIES.md).

## Verify the download

### SHA-256
```powershell
Get-FileHash .\CleanCoreAI-v0.1.0-win64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```
The hash must match the `CleanCoreAI-v0.1.0-win64.zip` line in `SHA256SUMS.txt`
(Linux/macOS: `sha256sum -c SHA256SUMS.txt --ignore-missing`).

### Build provenance (GitHub attestation)
The zip and the SBOM are attested by the release workflow with
[SLSA build provenance](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations).
With the [GitHub CLI](https://cli.github.com/):
```powershell
gh attestation verify .\CleanCoreAI-v0.1.0-win64.zip --repo TimurB15/CleanCore-AI
gh attestation verify .\sbom.cdx.json --repo TimurB15/CleanCore-AI
```
A successful verification proves the file was built by this repository's GitHub Actions release
workflow from the tagged source.

### SBOM
`sbom.cdx.json` is a CycloneDX software bill of materials for the bundled Python dependencies.

## Known limitations
- Legacy binary Office files (`.doc`, `.xls`, `.ppt`) are analyzed, but macro removal is not
  supported yet.
- Sandbox telemetry is limited to a process-list diff.
- The capa, FLOSS, Detect It Easy, Ghidra and ClamAV adapters are not tested against real tool
  installations in CI.
- No system-wide disinfection: CleanCore works on individual files and does not remove persistence,
  memory-resident or kernel threats.
- The executable is not code-signed.

## Safety notes
- The original file is never modified; it is stored in protected quarantine before any recovery.
- Analyzed content is never executed on your PC. Dynamic analysis only runs inside a verified-isolated
  disposable VM, and only if you set one up.
- Outputs labelled **unverified** (approved UNCERTAIN repairs) have not been proven clean — treat them
  with care.
- Cloud AI is off by default; when enabled, only metadata is sent, never file contents.
  See [PRIVACY.md](PRIVACY.md).
- Report vulnerabilities privately via
  [GitHub Security Advisories](https://github.com/TimurB15/CleanCore-AI/security/advisories/new).
  **Never attach live malware** to issues — use hashes.
