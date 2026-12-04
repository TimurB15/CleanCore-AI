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
