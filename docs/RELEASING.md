# Releasing CleanCore AI (maintainer checklist)

Releases are built and published by `.github/workflows/release.yml` when a tag `vX.Y.Z` is pushed.
The workflow refuses to publish if the tag does not match the package version.

## 1. Prepare
- [ ] `main` is green (CI + CodeQL); no open Dependabot security alerts that affect bundled packages.
- [ ] Bump the version in **both** places (must be identical):
  - `pyproject.toml` → `[project] version`
  - `src/cleancore/__init__.py` → `__version__`
- [ ] `CHANGELOG.md`: move *Unreleased* entries into `## [X.Y.Z] - YYYY-MM-DD`, update the compare
      links at the bottom. Only list features that are implemented **and** covered by passing tests;
      keep *Known limitations* honest.
- [ ] Write `docs/RELEASE_NOTES_X.Y.Z.md` (used as the GitHub Release body if present; otherwise
      notes are auto-generated).
- [ ] Update `README.md` status line and `docs/USER_GUIDE.md` if behaviour changed.

## 2. License review of bundled dependencies
- [ ] Compare `requirements.txt` against `docs/DEPENDENCIES.md`: every bundled package (including
      new transitive packages shown in the SBOM) has a license that permits redistribution.
- [ ] PySide6/Qt (LGPL-3.0): build stays **one-folder** (Qt DLLs replaceable); the release includes
      the Qt/PySide6 license texts and a note on how to obtain the Qt source.
- [ ] LIEF (Apache-2.0): NOTICE retained in the distribution.
- [ ] No GPL code (e.g. ClamAV) linked or bundled; external tools remain subprocess-only and are not
      shipped. No third-party YARA rules or signatures shipped without a compatible license.

## 3. Local dry run (optional but recommended)
```powershell
.\scripts\setup_dev.ps1
$py = "$env:USERPROFILE\.venvs\cleancore\Scripts\python.exe"
& $py -m ruff check src tests
$env:QT_QPA_PLATFORM = "offscreen"; & $py -m pytest
.\scripts\build.ps1
.\scripts\check_build.ps1
```
Start `dist\CleanCoreAI\CleanCoreAI.exe` manually once and run the synthetic test files through the
Analyze & Clean flow.

## 4. Tag
```powershell
git checkout main; git pull
git tag -a vX.Y.Z -m "CleanCore AI vX.Y.Z"
git push origin vX.Y.Z
```
Tags containing `-` (e.g. `v0.2.0-rc1`) are published as pre-releases.

## 5. Verify the published release
- [ ] The *Release* workflow succeeded (lint, tests, build, smoke check, attestation, release).
- [ ] Release assets present: `CleanCoreAI-vX.Y.Z-win64.zip`, `sbom.cdx.json`, `SHA256SUMS.txt`.
- [ ] Download the assets and check:
  ```powershell
  Get-FileHash .\CleanCoreAI-vX.Y.Z-win64.zip -Algorithm SHA256   # matches SHA256SUMS.txt
  gh attestation verify .\CleanCoreAI-vX.Y.Z-win64.zip --repo TimurB15/CleanCore-AI
  gh attestation verify .\sbom.cdx.json --repo TimurB15/CleanCore-AI
  ```
- [ ] SBOM: `sbom.cdx.json` opens as CycloneDX JSON and lists the pinned runtime dependencies with
      the versions from `requirements.txt`.
- [ ] Extract the zip on a clean Windows VM, start `CleanCoreAI.exe`, confirm the Dashboard engine
      list and the About/version string show X.Y.Z.

## 6. After the release
- [ ] Add an empty `## [Unreleased]` section to `CHANGELOG.md` if missing.
- [ ] If something is wrong: do **not** move or re-push a tag. Delete the GitHub Release if needed and
      ship a new patch version.
