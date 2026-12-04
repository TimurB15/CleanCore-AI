# Threat Model

## Assets
User's host system, user's files, analysis integrity (no false "clean" claims), user privacy, API keys.

## Adversary
Author of the analyzed file. They control every byte of input and may target CleanCore itself.

| Threat | Mitigation |
|---|---|
| Parser exploitation (pefile/LIEF/YARA-X/olefile) | Size limits, every engine wrapped, memory-safe parsers preferred (pure Python, Rust); external native tools run as separate processes with timeouts |
| Zip bombs / recursion | Member count, total size, ratio and depth limits; members scanned in memory, never extracted to disk |
| Path traversal in archives / output names | Archive names never used as paths; output file names sanitized |
| Accidental execution | No code path executes analyzed files on the host; quarantine format is XOR-obfuscated with a header so it is not runnable |
| Prompt injection via file strings into AI | Evidence minimized and labelled untrusted; AI output schema-validated; AI cannot approve or change plans |
| Malicious "repair" that hides malware | Only deterministic strategies; mandatory re-scan; Authenticode or hash proof; UNCERTAIN marked unverified |
| Data exfiltration via cloud AI | Off by default; explicit consent; metadata only, no binaries; strings opt-in |
| API key theft | Key from env or Windows Credential Manager, never written to settings or logs |
| Tampering with history | Hash-chained audit log with verification |
| Sandbox escape / host contamination | Dynamic analysis disabled unless VM preflight passes (no shared folders, clipboard, drag&drop; restricted NIC; snapshot rollback) |
| Malicious external tool binaries | Tools are user-installed from official sources; CleanCore records tool versions in reports; nothing is auto-downloaded |
| Third-party YARA rules deserialization bug (YARA-X GHSA-2jx3-ff3v-j7jj) | Rules compiled from source only |

## Out of scope / known limits
- Kernel-level or firmware malware, memory-only threats, and system-wide disinfection.
- Detection quality is bounded by the rules/engines available; CleanCore is not an antivirus.
