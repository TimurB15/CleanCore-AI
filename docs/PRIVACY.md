# Privacy

- CleanCore works fully offline by default. Analysis, quarantine, history and reports stay on your PC
  (`%LOCALAPPDATA%\CleanCoreAI` and your chosen output folder).
- **Local AI (Ollama)** sends minimized evidence only to the URL you configure (default `127.0.0.1`).
- **Cloud AI** is off by default and requires you to tick an explicit consent box. Only metadata is sent:
  hashes, file type and size, findings (titles, categories, severities, locations), engine status and
  the recovery plan. Extracted strings are sent only if you separately enable it. **File contents and
  binaries are never uploaded.**
- API keys are read from the `CLEANCORE_CLOUD_API_KEY` environment variable or Windows Credential
  Manager and are never stored in settings files or logs.
- No telemetry or analytics are collected by the project.

## Signature downloads (rule packs, ClamAV)
- CleanCore downloads YARA rule packs **only when you ask it to** (Settings → *Download YARA Forge
  rules…* after a confirmation dialog, or `cleancore rules update-yara-forge`). It then contacts
  `api.github.com` (release metadata) and `github.com` / GitHub's release CDN (the rule zip) over HTTPS.
  Nothing about your files, scans or PC is sent; GitHub sees an ordinary download request (IP address,
  a generic `CleanCore-AI rule-pack updater` user agent).
- Installing a pack from a local zip makes no network connection.
- ClamAV signatures are downloaded by ClamAV's own `freshclam` tool when you run it; CleanCore never
  runs freshclam and never uploads files to ClamAV or anyone else.
