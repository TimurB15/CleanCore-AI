# User Guide

## Install
Easiest: download `CleanCoreAI-<version>-win64.zip` from the GitHub Releases page, verify `SHA256SUMS.txt`, unzip and run `CleanCoreAI.exe`.

From source:
```powershell
git clone https://github.com/TimurB15/CleanCore-AI
cd CleanCore-AI
.\scripts\install.ps1
```
Then start **CleanCore AI** with `cleancore-gui` (or `python -m cleancore`).

## Clean a file (main flow)
1. Open **Analyze & Clean** and drop a file (or click *Browse*).
2. CleanCore analyzes it with every available engine, copies the original into quarantine and decides
   an outcome.
3. Results:
   - **Cleaned & verified** — the cleaned file (same name) is in your output folder
     (default `Documents\CleanCore Output`). Click *Open output folder*.
   - **Needs your approval** — a repair is possible but cannot be proven. Read the warnings; approve to
     get an *unverified* copy.
   - **Not recoverable** — the file is the malware itself, or malicious code is mixed into program code.
     The original stays in quarantine. Reinstall the software from the vendor, or add a trusted source
     (below) and try again.
   - **No threat detected** — nothing was removed. This is not a guarantee.

## Improve recovery: trusted sources
In **Settings → Trusted sources** add folders that hold vendor originals (e.g. a clean install on
another PC, an extracted installer). CleanCore can then rebuild an infected program from a validly
signed original with the same identity.

## Optional engines
Install from official sources and put on `PATH` or set the path in Settings:
capa, FLOSS, Detect It Easy (`diec`), ClamAV (`clamscan`), Ghidra (`analyzeHeadless`).
The Dashboard shows which engines are available.

## AI Analyst
Settings → AI: *Local* uses an Ollama-compatible server (e.g. `ollama pull llama3.1:8b`).
*Cloud* needs an OpenAI-compatible endpoint, the `CLEANCORE_CLOUD_API_KEY` variable and explicit
consent. The AI explains results; it never decides what is modified.

## Command line
```powershell
cleancore engines
cleancore analyze suspicious.exe
cleancore clean infected.docm -o C:\Cleaned
```
