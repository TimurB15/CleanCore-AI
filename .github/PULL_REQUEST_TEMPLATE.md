## Summary
<!-- What does this change and why? Link issues with "Fixes #123". -->

## Type of change
- [ ] Bug fix
- [ ] New engine / adapter
- [ ] New or changed recovery strategy
- [ ] UI / UX
- [ ] Docs / build / CI

## Checklist
- [ ] Tests added or updated, using **synthetic fixtures only** (`tests/fixtures/builders.py`) — no real malware, no EICAR string written to disk, no samples committed.
- [ ] `python -m ruff check src tests` passes.
- [ ] `python -m pytest` passes (with `QT_QPA_PLATFORM=offscreen` for UI tests).
- [ ] Docs updated where behaviour changed (`README.md`, `docs/ARCHITECTURE.md`, `docs/RECOVERY_POLICY.md`, `docs/USER_GUIDE.md`, `CHANGELOG.md` under *Unreleased*).
- [ ] No third-party code, rules or signatures added without checking the license permits redistribution; new dependencies are listed in `docs/DEPENDENCIES.md`.
- [ ] **Indicators vs detections:** packing, obfuscation, missing/invalid signatures, entropy and suspicious API imports are reported as `indicator`, never `detection`. Only `detection` findings can make a file MALICIOUS.
- [ ] New/changed engines are optional, time-limited and never crash the scan on hostile input; analyzed content is never executed on the host.
- [ ] New/changed recovery strategies are deterministic, have a proof step in `recovery/verification.py`, and an entry in `docs/RECOVERY_POLICY.md`. AI output cannot authorize or alter a recovery.

## Verification notes
<!-- How did you test this? Which outcomes (REPAIRABLE / UNCERTAIN / UNRECOVERABLE ...) did you exercise? -->
