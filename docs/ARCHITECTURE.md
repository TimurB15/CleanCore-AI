# CleanCore AI — Architecture

## Main user flow: "give it a file, get back the same file, clean"

```
file ──► Analyzer (all engines) ──► AnalysisResult (normalized Findings + details)
              │
              ├─► Quarantine: protected copy of the ORIGINAL (never modified)
              │
              ├─► Recovery planner ──► RecoveryPlan: NOT_NEEDED | REPAIRABLE | REBUILDABLE | UNCERTAIN | UNRECOVERABLE
              │
              └─► Executor (only REPAIRABLE/REBUILDABLE automatically; UNCERTAIN needs user Approval)
                     │
                     ├─ build candidate bytes with a deterministic strategy
                     ├─ verify: re-analyze candidate + strategy-specific proof (e.g. Authenticode valid)
                     └─ write  <output_dir>/<same file name>  +  manifest + HTML/JSON report
```

Recovery is only ever produced by **deterministic, auditable strategies**. AI output is advisory and
cannot create an `Approval` or change a plan.

### Recovery strategies

| Strategy id | File type | Outcome | Proof required before output is written |
|---|---|---|---|
| `trusted_restore` | any | REPAIRABLE | candidate from CleanCore's known-good baseline store, hash recorded earlier as clean, re-scan clean |
| `trusted_rebuild` | PE | REBUILDABLE | vendor-original found in a configured trusted source folder: same file name + same version-info identity, valid Authenticode, re-scan clean |
| `strip_appended_data` | signed PE | REPAIRABLE | malicious data appended after the Authenticode certificate table is removed; result's Authenticode verifies and re-scan clean |
| `extract_embedded_host` | PE (prepender infector) | REPAIRABLE if host is validly signed, otherwise UNCERTAIN | embedded original program carved from the overlay; Authenticode valid (or user approval), re-scan clean |
| `strip_overlay` | unsigned PE with detection only inside overlay | UNCERTAIN | user approval; re-scan clean; marked *unverified* |
| `ooxml_remove_macros` | .docm/.xlsm/.pptm/.docx… | REPAIRABLE | VBA project, ActiveX and external-template relationships removed; zip/rels/content-types consistent; re-scan clean |
| `pdf_disarm` | PDF | REPAIRABLE | active-content names (/JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia) neutralized in place with byte-length preserving rename; xref offsets unchanged; re-scan clean |
| `archive_remove_members` | ZIP | REPAIRABLE | malicious members dropped, remaining members copied byte-for-byte (CRC checked); re-scan clean |
| — | standalone scripts / malware with no legitimate part | UNRECOVERABLE | — |
| — | PE with detections inside code sections | UNRECOVERABLE (unless trusted restore/rebuild possible) | — |

## Module contracts (for contributors)

### Engine protocol — `core/engine.py`
Every analysis module exposes an `Engine` subclass with `name`, `optional`, `content_engine`,
`available() -> (ok, version, detail)`, `applies(ctx) -> bool`, `run(ctx) -> list[Finding]`.
Engines receive a `ScanContext` (`data`, `identity`, `settings`, `path`, `depth`, `details`,
`scan_embedded`). Engines are loaded by `core/orchestrator.py:ENGINE_CLASSES` in order; failures
of one engine never stop the scan.

`ctx.scan_embedded(label, bytes)` recursively analyzes embedded content (archive member, VBA
source, overlay payload) with content engines and returns findings whose `location` is prefixed
with the label (e.g. `zip:dir/a.exe`, `ooxml:vba:Module1`, `embedded_pe@4096`).

### Finding — `detection/findings.py`
`kind` is `detection` (evidence of malicious content), `indicator` (suspicious but NOT proof:
packing, obfuscation, unsigned, API imports, entropy) or `info`. Only detections can produce a
MALICIOUS verdict (`core/evidence.py:compute_verdict`).

`location` vocabulary: `file`, `header`, `section:<name>`, `overlay`, `appended_after_signature`,
`embedded_pe@<offset>`, `zip:<member>`, `ooxml:vba`, `ooxml:vba:<module>`, `ooxml:external_rel`,
`ooxml:activex`, `pdf`, `pdf:<keyword>`. Embedded findings are `<label>|<inner location>`.

### `ctx.details` schemas
- `details["signature"]`: `{"present": bool, "status": "valid"|"invalid"|"unsigned"|"unavailable", "code": int|None, "message": str}`
- `details["pe"]`: `{"machine", "is_64", "is_dll", "timestamp", "entry_point_rva", "entry_section",
  "sections": [{"name","virtual_address","virtual_size","raw_offset","raw_size","entropy","executable","writable"}],
  "imports": {dll: [func,...]}, "overlay_offset": int|None, "overlay_size": int,
  "security_dir": {"offset","size"}|None, "signed_end": int|None,
  "appended_after_signature": {"offset","size","all_zero"}|None,
  "embedded_pe": [{"offset","size","valid"}], "version_info": {str: str}}`
- `details["archive"]`: `{"members": [{"name","size","compressed_size","is_dir","file_type","sha256","unsafe_path"}], "bomb": bool, "truncated": bool}`
- `details["document"]`: OOXML `{"kind":"ooxml","has_macros","vba_parts","macro_modules":[{"name","autoexec","suspicious"}],"external_relationships":[{"part","target","type"}],"activex_parts"}`; PDF `{"kind":"pdf","keywords":{name: count}}`
- `details["strings"]`: `{"count", "iocs": {"urls","ips","domains","registry","paths"}, "decoded": [...], "sample": [...]}`

### Service API — `core/orchestrator.py`
`CleanCoreService(settings, home)`: `.analyze(path)`, `.plan(result)`, `.clean(path, approval, progress, output_dir) -> CleanReport`.

### Recovery — `recovery/`
- `models.py`: `RecoveryOutcome`, `RecoveryPlan`, `VerificationReport`, `RecoveryResult`
- `planner.py`: `plan_recovery(result, settings) -> RecoveryPlan`
- `executor.py`: `execute_plan(plan, result, settings, analyzer, out_dir, approval) -> RecoveryResult`
- `quarantine.py`: `Quarantine(root, db)` with `store/list/get/restore/delete`
- `restoration.py`, `trusted_rebuild.py`, `verification.py`, `strategies.py`

### Storage / reports
- `storage/database.py`: `Database(path)` — SQLAlchemy/SQLite: scans, quarantine items, baselines.
- `storage/evidence_vault.py`: known-good baseline store (`register(path)`, `find_candidates(name)`).
- `reports/json_report.py: dumps(result, plan, recovery) -> str`; `reports/html_report.py: render(...) -> str` (all values HTML-escaped).

## Security boundaries
- File content is untrusted; never executed on the host. External tools run as subprocesses with
  timeouts and no shell. Dynamic analysis only inside a verified-isolated VM (`sandbox/`).
- AI receives minimized evidence; cloud AI requires explicit consent; no binaries are uploaded.
- Originals are always preserved; outputs are new files; every action is written to a
  hash-chained audit log.

## Hardening contracts (added after security review)
- **`EngineError`** (`core/engine.py`): engines raise it on tool failure, timeout or unparsable output.
  The orchestrator then sets `EngineStatus.ran = False` and `detail = "error: …"`. Recovery verification
  requires every engine that detected the original to have run successfully on the candidate.
- **`ScanBudget`** (`core/engine.py`, `ctx.budget`): one budget per top-level scan, shared through all
  embedded sub-scans — decompressed bytes (`MAX_SCAN_DECOMPRESSED_TOTAL`), embedded scan count
  (`MAX_EMBEDDED_SCANS`) and a wall-clock deadline (`MAX_SCAN_SECONDS`). Engines that decompress call
  `ctx.budget.consume_bytes(n)`. Embedded scans are de-duplicated by SHA-256.
- **`details["budget_exhausted"]`** is always present; when true the analysis is incomplete and no
  recovery output can be verified (`rescan_complete` check).
- **Private scan copy**: `analyze_path` reads the file once and gives external tools a private temporary
  copy (`ctx.path`), removing the time-of-check/time-of-use gap. `identity.path` keeps the user's path.
- **External tools** run inside a Windows Job Object (kill-on-close); timeouts kill the whole process tree.
- **Plan ids** are a hash of file SHA-256 + outcome + strategy + parameters, so a user approval is bound to
  exactly one file content and one operation.
- **Embedded-host identity binding**: a signed program carved from an infected file is only REPAIRABLE when
  its version identity matches the outer file (or a baseline); otherwise UNCERTAIN.
- **Sandbox**: isolation is re-checked after snapshot restore and before the VM starts.

## Side-loading & masquerade detection
- `details["pe"]` also carries `exports`, `export_count`, `delay_imports` and `signals` (signal name → evidence).
- PE indicators: forged/stub Authenticode signature (HIGH), DLL with exports but no imports (MEDIUM),
  library-mimicking exports with a mismatched identity (MEDIUM), file name ≠ OriginalFilename (LOW),
  non-standard section names (LOW), file inflation (LOW).
- `core/correlation.py: correlate(findings, details)`: ≥3 strong signals in one PE → `detection` HIGH
  "Masquerading library with forged signature"; 2 → correlated HIGH indicator (verdict SUSPICIOUS).
- `inspection/sideload.py: SideloadEngine` reads (never executes) sibling files in the analyzed file's
  original folder: a suspicious DLL next to a validly signed host that loads it → `detection`
  (category `sideloading`); an EXE whose sibling DLL shows the payload pattern → HIGH indicator.
  Results in `details["sideload"]`.
