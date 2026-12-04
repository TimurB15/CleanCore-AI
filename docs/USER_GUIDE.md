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

## Recognize known malware: signature rule packs and ClamAV
Out of the box CleanCore only has its own small rule set and structural heuristics, so **known malware
may not be recognized**. The Dashboard shows a warning while no third-party signature source is active.
Add at least one of:

**YARA rule packs** (Settings → *Signature rule packs*, or the command line):
- *Download YARA Forge (core) rules…* fetches the latest weekly package from
  https://github.com/YARAHQ/yara-forge/releases (`yara-forge-rules-core.zip`; `extended` and `full` are
  larger and noisier). You are asked to confirm first; the download is HTTPS-only, size-capped and
  checked against the SHA-256 digest GitHub publishes. Nothing is uploaded.
- *Install pack from zip…* installs any zip of `.yar`/`.yara` files (e.g. a signature-base export).
  Only rule files are extracted; archives with path traversal or zip-bomb characteristics are refused.
- Packs live in `%LOCALAPPDATA%\CleanCoreAI\rules\packs\<name>\` with a `pack.json` recording source,
  version, archive SHA-256 and license note. Each pack is compiled separately; rules that yara-x cannot
  compile are skipped and reported on the Dashboard (YARA engine detail).
- Rules with a `score` meta (YARA Forge, signature-base) are weighted by it: score ≥ 75 is a
  detection (MALICIOUS), 60–74 a medium detection (SUSPICIOUS), 40–59 an indicator, lower or missing a
  weak indicator.
- The rules are written by third parties under their own licenses (see each rule's `license` meta);
  you are responsible for complying with them. CleanCore does not redistribute them.

```powershell
cleancore rules list [--compile]
cleancore rules update-yara-forge --tier core      # core | extended | full
cleancore rules install my-rules.zip --name my-rules --source https://example.org/my-rules.zip
cleancore rules remove my-rules
```

**ClamAV**: run `cleancore clamav-help` for step-by-step instructions. Install it from
https://www.clamav.net/downloads, then run `freshclam` to download its signatures. CleanCore finds
`clamscan.exe` on PATH or in `C:\Program Files\ClamAV`, and warns when the signature database is older
than 7 days.
