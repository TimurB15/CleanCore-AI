# Installs CleanCore AI for the current user into a dedicated virtual environment
# and creates a Start Menu shortcut. Does not download or install any external analysis tool.
param([string]$InstallDir = "$env:LOCALAPPDATA\Programs\CleanCoreAI")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $InstallDir "venv"
New-Item -ItemType Directory -Force $InstallDir | Out-Null
py -3.12 -m venv $venv
$py = Join-Path $venv "Scripts\python.exe"
& $py -m pip install --upgrade pip
& $py -m pip install -r (Join-Path $root "requirements.txt")
& $py -m pip install $root --no-deps
$pyw = Join-Path $venv "Scripts\pythonw.exe"
$lnk = Join-Path ([Environment]::GetFolderPath("Programs")) "CleanCore AI.lnk"
$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($lnk)
$sc.TargetPath = $pyw
$sc.Arguments = "-m cleancore"
$sc.WorkingDirectory = $InstallDir
$sc.Save()
Write-Host "Installed. Start 'CleanCore AI' from the Start Menu, or run: & '$py' -m cleancore"
