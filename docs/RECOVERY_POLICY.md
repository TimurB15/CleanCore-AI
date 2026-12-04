# Recovery Policy

CleanCore's promise: **you give it a file; you get back the same file with the malware removed — or a
clear explanation of why that cannot be done safely.**

## Rules
1. The original file is never modified. It is copied into protected quarantine before any recovery.
2. A cleaned copy is written to the output folder with the same file name (or `name (cleaned N).ext`
   if a file already exists there).
3. Only deterministic strategies listed in `ARCHITECTURE.md` produce output. Each has a proof:
   - Authenticode signature valid again (signed programs with appended payloads, prepender-infected
     hosts, vendor originals),
   - known-good hash restored (baseline vault),
   - structural consistency (Office/ZIP/PDF surgery) and
   - a full re-scan showing no remaining detections of MEDIUM severity or higher.
4. If malicious and legitimate functionality cannot be reliably separated — e.g. malicious code
   inside a program's code sections without a trusted original — automatic repair is **rejected**
   (UNRECOVERABLE).
5. UNCERTAIN plans run only with an explicit user approval and the output is labelled **unverified**.
6. AI recommendations never authorize modifications and never alter a plan.
7. "No threat detected" is not a guarantee of safety; reports always say which engines ran.

## Outcome meanings
| Outcome | Meaning |
|---|---|
| NOT_NEEDED | No detections. Nothing removed. |
| REPAIRABLE | Malicious part is separable; repaired copy verified. |
| REBUILDABLE | Malicious file replaced by a verified vendor/trusted original. |
| UNCERTAIN | A repair is possible but cannot be proven; needs your approval. |
| UNRECOVERABLE | No legitimate part can be safely recovered; original stays in quarantine. |
