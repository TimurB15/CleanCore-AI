# ADR 0001 — Core architecture decisions

Status: accepted (2026-12-03)

## Context
CleanCore AI must analyze potentially malicious Windows files and, where possible, return the same
file with malicious content removed — without ever disguising malicious functionality or damaging
legitimate software. See `REPOSITORY_RESEARCH.md` for the upstream evaluation.

## Decisions
1. **Python 3.12 + PySide6 desktop app, SQLite via SQLAlchemy, Pydantic models.**
2. **Every analysis engine is an optional adapter** behind one `Engine` protocol. The app works when
   any engine is missing; the UI and reports show which engines ran.
3. **In-process libraries:** pefile (MIT) as primary PE parser, LIEF (Apache-2.0) for cross-validation,
   YARA-X (BSD-3) for rules, olefile (BSD-2) for VBA projects. Chosen because they ship Windows wheels.
4. **External tools via subprocess only:** capa, FLOSS, Detect It Easy, Ghidra, ClamAV. Not bundled,
   not linked (keeps licenses clean — ClamAV is GPL-2.0 — and isolates crashes on hostile input).
5. **YARA (C) not used**; YARA-X supersedes it and needs no compiler.
6. **VeraxCore and CProc rejected** (unavailable / unlicensed). No third-party code copied.
7. **Recovery = deterministic strategies with proofs**, not AI patching. Outcomes:
   NOT_NEEDED, REPAIRABLE, REBUILDABLE, UNCERTAIN (needs human approval, output marked unverified),
   UNRECOVERABLE. Authenticode verification (WinVerifyTrust, offline) is the strongest proof
   available and is required for PE strategies that claim "verified".
8. **AI is advisory only.** `Approval` objects can only be created with `approved_by="user"` from
   UI/CLI code paths. AI receives minimized metadata; cloud requires explicit consent.
9. **Originals are never modified.** They are preserved in an obfuscated quarantine format and the
   cleaned copy is written to a separate output folder under the same file name.
10. **Dynamic analysis only in a verified-isolated VirtualBox VM**; disabled otherwise.
11. **Tamper-evident audit log** (hash-chained JSONL) of every analysis, quarantine and recovery.

## Consequences
- Many infections (code woven into a program's sections) are honestly reported UNRECOVERABLE unless a
  trusted original is available (`trusted_restore` / `trusted_rebuild`).
- Users get best results by configuring trusted sources (installed vendor copies, extracted
  installers) and registering known-good baselines.
