# Smoke test for the PyInstaller one-folder build produced by scripts/build.ps1.
# Verifies that expected files exist. Does NOT launch the GUI or execute the program.
param([string]$Dist = "")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Dist) { $Dist = Join-Path $root "dist\CleanCoreAI" }

$failures = @()
function Test-Required([string]$RelPath, [int64]$MinBytes = 1) {
  $p = Join-Path $Dist $RelPath
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
    $script:failures += "missing: $RelPath"
    return
  }
  $len = (Get-Item -LiteralPath $p).Length
  if ($len -lt $MinBytes) { $script:failures += "too small ($len bytes): $RelPath" }
  else { Write-Host ("ok   {0,-24} {1,12:N0} bytes" -f $RelPath, $len) }
}

if (-not (Test-Path -LiteralPath $Dist -PathType Container)) {
  Write-Error "Build output folder not found: $Dist (run scripts\build.ps1 first)"
  exit 1
}

Test-Required "CleanCoreAI.exe" 100KB
Test-Required "sbom.cdx.json" 100
Test-Required "LICENSE"
Test-Required "README.md"
Test-Required "DEPENDENCIES.md"

# PE header sanity check on the executable (reads bytes only).
$exe = Join-Path $Dist "CleanCoreAI.exe"
if (Test-Path -LiteralPath $exe) {
  $fs = [IO.File]::OpenRead($exe)
  try {
    $buf = New-Object byte[] 2
    [void]$fs.Read($buf, 0, 2)
    if ([Text.Encoding]::ASCII.GetString($buf) -ne "MZ") { $failures += "CleanCoreAI.exe has no MZ header" }
  } finally { $fs.Dispose() }
}

# SBOM must be valid CycloneDX JSON and list at least one component.
$sbom = Join-Path $Dist "sbom.cdx.json"
if (Test-Path -LiteralPath $sbom) {
  try {
    $doc = Get-Content -LiteralPath $sbom -Raw | ConvertFrom-Json
    if ($doc.bomFormat -ne "CycloneDX") { $failures += "sbom.cdx.json: bomFormat is '$($doc.bomFormat)'" }
    elseif (-not $doc.components -or @($doc.components).Count -lt 1) { $failures += "sbom.cdx.json: no components" }
    else { Write-Host ("ok   SBOM: CycloneDX {0}, {1} components" -f $doc.specVersion, @($doc.components).Count) }
  } catch { $failures += "sbom.cdx.json: not valid JSON ($($_.Exception.Message))" }
}

# PyInstaller 6 one-folder layout keeps dependencies (incl. replaceable Qt DLLs) in _internal.
$internal = Join-Path $Dist "_internal"
if (-not (Test-Path -LiteralPath $internal -PathType Container)) { $failures += "missing: _internal\ (PyInstaller dependency folder)" }
elseif (-not (Get-ChildItem -LiteralPath $internal -Recurse -Filter "Qt6Core.dll" -ErrorAction SilentlyContinue | Select-Object -First 1)) {
  $failures += "Qt6Core.dll not found under _internal\ (PySide6 not collected?)"
} else { Write-Host "ok   _internal\ with Qt6Core.dll" }

if ($failures.Count) {
  $failures | ForEach-Object { Write-Host "FAIL $_" -ForegroundColor Red }
  exit 1
}
Write-Host "Build smoke check passed: $Dist" -ForegroundColor Green
exit 0
