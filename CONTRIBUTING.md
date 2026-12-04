# Contributing

1. `.\scripts\setup_dev.ps1` creates a virtual environment and installs dev dependencies.
2. Read `docs/ARCHITECTURE.md` (engine protocol, finding model, details schemas).
3. Add tests with **synthetic** fixtures only — never real malware, never the EICAR string on disk.
4. `python -m ruff check src tests` and `python -m pytest` must pass.
5. New engines must be optional, must not crash on hostile input, and must classify packing,
   obfuscation, missing signatures and API imports as `indicator`, never `detection`.
6. New recovery strategies need a proof step in `recovery/verification.py` and an entry in
   `docs/RECOVERY_POLICY.md`.
7. Do not vendor third-party code or signatures without checking the license allows redistribution.
