# Repository Research (Phase 0)

Research date: 2026-12-03. Metadata was gathered from the GitHub REST API (license, last push,
latest release, published security advisories) and by reading upstream READMEs/manifests.
No third-party code was cloned into this repository and no third-party project was executed
during research. No malware samples were downloaded.

Summary of decisions:

| Project | License | Decision | How CleanCore uses it |
|---|---|---|---|
| Ghidra | Apache-2.0 | Optional external adapter | Headless `analyzeHeadless` subprocess, user-installed |
| YARA | BSD-3-Clause | Not used directly | Superseded by YARA-X for our purposes |
| YARA-X | BSD-3-Clause | **Core dependency (optional at runtime)** | `yara-x` Python wheel |
| capa | Apache-2.0 | Optional external adapter | `capa` CLI subprocess with JSON output |
| FLOSS | Apache-2.0 | Optional external adapter | `floss` CLI subprocess with JSON output; built-in string extractor fallback |
| LIEF | Apache-2.0 | **Core dependency (optional at runtime)** | `lief` Python wheel |
| pefile | MIT | **Core dependency** | Primary PE parser and recovery engine basis |
| Detect It Easy | MIT | Optional external adapter | `diec` CLI subprocess with JSON output |
| VeraxCore (alisakkaf) | n/a | **Rejected – repository unavailable** | Not used |
| CProc (pyinstance) | **No license** | **Rejected for code reuse** | Ideas only (bounded archive inspection, optional-tool design) |

None of the third-party tools are bundled or redistributed. Users install them from their
official sources; CleanCore detects them on `PATH` or via configured paths.

---

## 1. Ghidra
- **URL:** https://github.com/NationalSecurityAgency/ghidra
- **License:** Apache-2.0
- **Main functionality:** Full software reverse-engineering suite (disassembler, decompiler,
  scripting, headless analyzer).
- **Relevant modules:** `support/analyzeHeadless`, Java/Python (PyGhidra) script API.
- **Maintenance:** Very active (push 2026-12-02, release `Ghidra_12.2_build` 2026-10-22,
  ~100k stars, ~2.2k open issues).
- **Security concerns:** 30 published GHSA advisories, including high-severity items
  (GHSA-xphx-c697-5gm2 command injection in an ssh-gdbserver image command,
  GHSA-qm7x-8wxx-mpr5 path traversal in a bundled script, crafted Mach-O heap exhaustion).
  Ghidra parses untrusted input in a JVM with large attack surface.
- **Windows compatibility:** Yes (requires JDK 21+).
- **Integration complexity:** High (JVM, large install, slow analysis).
- **Overlap:** Overlaps with capa/LIEF for import/section info; unique for decompilation.
- **Decision:** Optional adapter only. Run `analyzeHeadless` with `-readOnly`, a temporary
  project directory, a timeout and no user scripts other than our own export script. Never
  bundle Ghidra.

## 2. YARA
- **URL:** https://github.com/VirusTotal/yara
- **License:** BSD-3-Clause
- **Main functionality:** Pattern-matching rule engine (C).
- **Maintenance:** Maintained (v4.6.0, 2026-10-27) but upstream directs new development to YARA-X.
- **Security concerns:** C parser of untrusted data; historical CVEs in modules.
- **Windows compatibility:** Yes, but Python binding (`yara-python`) needs compilation or
  third-party wheels.
- **Overlap:** Full overlap with YARA-X.
- **Decision:** Not integrated. YARA-X is rule-compatible for the large majority of rules and
  ships prebuilt wheels.

## 3. YARA-X
- **URL:** https://github.com/VirusTotal/yara-x
- **License:** BSD-3-Clause
- **Main functionality:** Rust rewrite of YARA with Python bindings.
- **Maintenance:** Very active (v1.25.0, 2026-11-26).
- **Security concerns:** 3 advisories: heap corruption when one Scanner is used across OS
  threads (C/Go APIs), DEX memory exhaustion not bounded by timeout, unsafe
  `Rules::deserialize`. **Mitigations in CleanCore:** one scanner per scan call, scanner never
  shared across threads, scan timeout set, we never deserialize precompiled rules from
  untrusted sources (rules are compiled from source text).
- **Windows compatibility:** Yes, prebuilt wheels.
- **Integration complexity:** Low.
- **Decision:** Integrated through `detection/yara_engine.py`. Ships with a small set of
  **original** CleanCore rules (MIT) — no third-party rule sets are redistributed.

## 4. capa
- **URL:** https://github.com/mandiant/capa
- **License:** Apache-2.0 (rules repository is also Apache-2.0)
- **Main functionality:** Identifies program capabilities (ATT&CK/MBC mapped).
- **Maintenance:** Active (v10.0.0, 2026-10-16).
- **Security concerns:** No published advisories. Heavy dependency tree (vivisect etc.).
- **Windows compatibility:** Yes; standalone `capa.exe` releases.
- **Integration complexity:** Medium as a library (pulls many deps), low as CLI (`-j` JSON).
- **Decision:** Optional CLI adapter (`capa -j`). Avoids pinning its dependency tree into ours.

## 5. FLOSS
- **URL:** https://github.com/mandiant/flare-floss
- **License:** Apache-2.0
- **Main functionality:** Static + emulated extraction of stack/tight/decoded strings.
- **Maintenance:** Active (v3.2.0, 2026-10-16).
- **Security concerns:** Uses emulation (vivisect) — runs no native code, but slow on large
  binaries; enforce timeout.
- **Windows compatibility:** Yes; standalone `floss.exe` releases.
- **Decision:** Optional CLI adapter (`floss -j`). CleanCore has its own ASCII/UTF-16 extractor
  and simple XOR/Base64 heuristics as fallback.

## 6. LIEF
- **URL:** https://github.com/lief-project/LIEF
- **License:** Apache-2.0
- **Main functionality:** Parse/modify PE, ELF, Mach-O.
- **Maintenance:** Active (1.0.0, 2026-07-12; pushes daily).
- **Security concerns:** 1 low advisory (ELF note allocation). Native parser of untrusted data;
  wrap in try/except and size limits.
- **Windows compatibility:** Yes, wheels.
- **Overlap:** Overlaps pefile for PE parsing.
- **Decision:** Optional secondary parser (`reverse_engineering/lief_adapter.py`) used for
  cross-validation and non-PE formats (ELF/Mach-O identification). **Not** used to write
  repaired binaries: recovery uses byte-exact operations that are easier to audit.

## 7. pefile
- **URL:** https://github.com/erocarrera/pefile
- **License:** MIT
- **Main functionality:** Pure-Python PE parser.
- **Maintenance:** Maintained (repo active, last tagged release v2024.8.26).
- **Security concerns:** No advisories; pure Python so memory-safe, but can be slow on hostile
  inputs — `fast_load` + explicit directory parsing + file size limit.
- **Decision:** Core PE parser (headers, sections, imports, overlay, security directory).

## 8. Detect It Easy
- **URL:** https://github.com/horsicq/Detect-It-Easy
- **License:** MIT
- **Main functionality:** Packer/compiler/protector identification with signature DB.
- **Maintenance:** Very active (DB releases 2026-04, pushes daily).
- **Security concerns:** No advisories; native code parsing untrusted input.
- **Windows compatibility:** Yes (`diec.exe` console tool).
- **Decision:** Optional CLI adapter (`diec --json`). Not bundled.

## 9. VeraxCore Antivirus (alisakkaf/VeraxCore-Antivirus)
- **URL:** https://github.com/alisakkaf/VeraxCore-Antivirus
- **Status:** GitHub API returns **404** for the repository and the user's repository list;
  it is deleted, renamed or private. Unrelated repositories named "VeraxCore" exist under other
  owners and were not considered.
- **Decision:** **Rejected** — source, license and provenance cannot be verified.

## 10. CProc (pyinstance/Cproc)
- **URL:** https://github.com/pyinstance/Cproc
- **License:** **None declared** (all rights reserved by default).
- **Main functionality:** Static malware analysis CLI for archived samples; optional Ghidra,
  RetDec, FLOSS; indicator extraction and deobfuscation heuristics.
- **Maintenance:** Single author, 1 star, last push 2026-09-16, no releases.
- **Dependencies:** pycryptodome, rich, click, colorama, pefile, capstone.
- **Security concerns:** Repository contains a ~1 MB HTML analysis report of a real malware
  group, and sample-specific decoders. No license.
- **Decision:** **No code reused** (no license). Design ideas consistent with our own spec
  (bounded archive member inspection, optional external tools) were independently implemented.

---

## Optional: ClamAV
- **License:** GPL-2.0. Used only as an **external process** (`clamscan`/`clamdscan`) if the user
  has installed it. Not linked, not bundled; signatures are not redistributed. Not mandatory.

## Explicit exclusions honoured
Microsoft Defender, Malwarebytes, commercial AV APIs and any detection-bypass functionality are
not integrated.
