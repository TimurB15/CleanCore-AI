# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- DLL side-loading detection: a suspicious DLL next to a validly signed program that loads it is a
  detection; the host program is flagged as a side-loading lure. Verified against a real side-loading
  kit (renamed signed Notepad++ updater + fake `libcurl.dll`), which 0.1.0 missed.
- Masquerade signals: forged/stub Authenticode signatures, DLLs exporting functions with no imports,
  exports mimicking well-known libraries, identity mismatch, non-standard sections, file inflation; a
  correlation step turns 3+ strong signals into a detection. Checked against ~1,070 legitimate binaries
  with no false SUSPICIOUS/MALICIOUS verdicts.
- Third-party YARA rule packs (e.g. YARA Forge), installed only on explicit user action, with score-based
  severity; `cleancore rules …` commands and a Settings section. Better ClamAV discovery with database
  age warnings.
- "Limited coverage" warning on results and reports when no rule pack or ClamAV is installed.

### Changed
- The main window opens in about a second; engines load in the background. Large native modules
  (LIEF, YARA-X) are imported lazily.

## [0.1.0] - 2026-12-03

Initial MVP.

### Added
- **Analyze & Clean** flow (GUI drag-and-drop and `cleancore clean <file> -o <dir>` CLI) with four
  outcome cards: *Cleaned & verified*, *Needs your approval*, *Not recoverable*, *No threat detected*.
- `cleancore analyze`, `cleancore engines` and `cleancore baseline` (register known-good copies) CLI
  commands; a matching *Register known-good copies* button in Settings.
- Recovery planner with outcomes `NOT_NEEDED`, `REPAIRABLE`, `REBUILDABLE`, `UNCERTAIN`,
  `UNRECOVERABLE`; only deterministic strategies may produce output, each with a proof step:
  - `strip_appended_data` — payload appended after an Authenticode signature removed; signature must
    verify again.
  - `extract_embedded_host` — original program carved out of a prepender infector (REPAIRABLE when the
    host is validly signed, otherwise UNCERTAIN).
  - `strip_overlay` — unsigned PE with detections only in the overlay (UNCERTAIN, needs approval,
    output labelled *unverified*).
  - `trusted_restore` — restore from the known-good baseline vault.
  - `trusted_rebuild` — rebuild from a validly signed vendor original with the same identity in a
    configured trusted source folder.
  - `ooxml_remove_macros` — VBA projects, ActiveX and external template relationships removed from
    OOXML documents with package consistency checks.
  - `pdf_disarm` — byte-length-preserving neutralization of PDF active content (`/JavaScript`, `/JS`,
    `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`) with xref offsets unchanged. All
    standard stream filters are decoded for inspection; PDFs whose active content sits inside encoded
    streams, or that contain undecodable/encrypted streams, are refused rather than "cleaned".
  - `archive_remove_members` — malicious ZIP members dropped, the rest copied byte-for-byte (CRC
    checked).
  - Every strategy requires a clean re-scan (no remaining detections of MEDIUM severity or higher).
- Refusal path: programs with malicious code inside their own code sections and no trusted original
  are reported as `UNRECOVERABLE` instead of being "repaired".
- Analysis engines: PE analysis (pefile), offline Authenticode verification (WinVerifyTrust), LIEF,
  YARA-X with original CleanCore rules, archive inspection (incl. zip-bomb and path-traversal checks),
  OOXML/PDF document inspection, string and IOC extraction, recursive scanning of embedded content.
- Optional external-tool adapters (subprocess, timeouts, no shell): capa, FLOSS, Detect It Easy,
  Ghidra headless, ClamAV.
- Finding model separating `detection`, `indicator` and `info`; packing, obfuscation, missing
  signatures, entropy and API imports are indicators only and cannot produce a MALICIOUS verdict.
- Protected quarantine (original never modified) with restore/delete, SQLite history database,
  known-good baseline vault and hash-chained tamper-evident audit log.
- JSON and HTML reports (HTML-escaped) and recovery manifests with before/after hashes.
- Hybrid AI analyst: local Ollama-compatible provider or cloud OpenAI-compatible provider (off by
  default, explicit consent, metadata only). AI output is advisory and cannot authorize or alter a
  recovery plan.
- Optional dynamic analysis only inside a verified-isolated disposable VirtualBox VM.
- PySide6 desktop UI: Dashboard, Analyze & Clean, Analysis, Recovery, Quarantine, History, AI and
  Settings pages.
- Security hardening from an internal review: plan ids bound to file content and operation; signed
  embedded programs must match the infected file's identity; Authenticode certificate-table padding
  validated; ZIP local headers cross-checked with the central directory; OOXML relationships parsed
  with a real XML parser; one shared decompression/time budget per scan with SHA-256 de-duplication;
  external tools run in a kill-on-close Job Object and analyze a private copy of the file; engine
  errors never count as a successful re-check; sandbox isolation re-checked after snapshot restore;
  cloud AI refuses redirects and withholds file-derived text unless explicitly enabled; UI renders
  file-derived text as plain text.
- 322 automated tests using synthetic fixtures only (including real Authenticode round-trips on the
  test machine's signed `python.exe`).
- Windows one-folder PyInstaller build with CycloneDX SBOM, CI (ruff + pytest on Windows), CodeQL,
  Dependabot, and a tag-triggered release workflow publishing a zip, SBOM, `SHA256SUMS.txt` and
  build-provenance attestation.

### Known limitations
- Legacy binary Office formats (`.doc`, `.xls`, `.ppt`) are analyzed, but macro removal is **not
  supported**.
- Sandbox telemetry is limited to a before/after process-list diff (no file, registry or network
  tracing).
- The capa, FLOSS, Detect It Easy, Ghidra and ClamAV adapters are tested only with mocked tool output;
  they are **not** tested against real tool installations in CI.
- No system-wide disinfection: CleanCore works on individual files you give it. It does not scan
  memory, boot sectors, services, scheduled tasks or the kernel, and does not remove persistence.
- The VirtualBox sandbox is tested only against a simulated `VBoxManage`, not a real VirtualBox install.
- A PDF whose only problem is an undecodable stream is reported as *No threat detected* with an
  indicator; it is never cleaned, but the verdict does not flag it as suspicious.
- PE self-extracting archives and PDF/ZIP polyglots are identified but their ZIP payload is not
  scanned member-by-member.
- `trusted_restore` only works for files whose known-good copy was registered beforehand.
- "No threat detected" is never a guarantee that a file is safe.

[Unreleased]: https://github.com/TimurB15/CleanCore-AI/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/TimurB15/CleanCore-AI/releases/tag/v0.1.0
