# Builds a one-folder Windows distribution with PyInstaller and a CycloneDX SBOM.
# One-folder (not one-file) keeps Qt libraries replaceable as required by the LGPL.
param([string]$Python = "$env:USERPROFILE\.venvs\cleancore\Scripts\python.exe")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  & $Python -m PyInstaller --noconfirm --clean --windowed --name CleanCoreAI `
    --paths src `
    --collect-data cleancore `
    --collect-submodules cleancore `
    --hidden-import cleancore.inspection.signatures --hidden-import cleancore.inspection.pe_analyzer `
    --hidden-import cleancore.inspection.archive_analyzer --hidden-import cleancore.inspection.document_analyzer `
    --hidden-import cleancore.inspection.strings --hidden-import cleancore.detection.yara_engine `
    --hidden-import cleancore.detection.capa_engine --hidden-import cleancore.detection.floss_engine `
    --hidden-import cleancore.detection.clamav_engine --hidden-import cleancore.reverse_engineering.lief_adapter `
    --hidden-import cleancore.reverse_engineering.detect_it_easy_adapter `
    --hidden-import cleancore.reverse_engineering.ghidra_adapter `
    src\cleancore\__main__.py
  if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
  & $Python -m cyclonedx_py requirements requirements.txt --pyproject pyproject.toml --output-reproducible -o dist\CleanCoreAI\sbom.cdx.json
  if ($LASTEXITCODE -ne 0) { throw "SBOM generation failed with exit code $LASTEXITCODE" }
  Copy-Item LICENSE, README.md, docs\DEPENDENCIES.md dist\CleanCoreAI\
  Write-Host "Build output: dist\CleanCoreAI"
} finally { Pop-Location }
