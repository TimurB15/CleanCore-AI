# Creates a development virtual environment and installs pinned dev dependencies.
# Qt DLLs fail to load from very long paths, so the venv lives in a short location by default.
param([string]$VenvPath = "$env:USERPROFILE\.venvs\cleancore")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path $VenvPath)) { py -3.12 -m venv $VenvPath }
$py = Join-Path $VenvPath "Scripts\python.exe"
& $py -m pip install --upgrade pip
& $py -m pip install -r (Join-Path $root "requirements-dev.txt")
& $py -m pip install -e $root --no-deps
Write-Host "Dev environment ready: $py"
Write-Host "Run tests:  & '$py' -m pytest"
Write-Host "Start app:  & '$py' -m cleancore"
