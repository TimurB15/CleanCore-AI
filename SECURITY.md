# Security Policy

## Reporting a vulnerability
Please report vulnerabilities privately via **GitHub Security Advisories**
("Security" tab → "Report a vulnerability"). Do not open public issues for security bugs and do not
attach live malware. Include affected version, impact and a harmless reproducer if possible.
We aim to acknowledge reports within 7 days.

## Scope
Parser crashes or hangs on crafted input, quarantine escape, path traversal, any path that executes
analyzed content on the host, AI prompt injection that changes recovery decisions, privacy leaks to
cloud providers, and false "verified clean" results produced by a recovery strategy.

## Safe handling
Never submit real malware to this repository. Tests use synthetic fixtures only
(see `tests/fixtures/builders.py`).
