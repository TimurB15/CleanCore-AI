"""Optional ClamAV adapter. Runs a user-installed ``clamscan`` (or ``clamdscan``) as an external process.

ClamAV is GPL-2.0; it is never linked, bundled, or required, and its signatures are not redistributed.
Output format parsed: ``<path>: <SignatureName> FOUND`` (with ``--no-summary --stdout``).
Exit codes: 0 = clean, 1 = virus found, 2 = error.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cleancore.core.engine import Engine, EngineError, ScanContext
from cleancore.detection.external import ToolError, find_tool, path_arg, run_tool
from cleancore.detection.findings import Finding, Severity, ThreatCategory

TOOL_NAMES = ("clamscan", "clamscan.exe", "clamdscan", "clamdscan.exe")
MAX_DB_AGE_DAYS = 7
CVD_HEADER_SIZE = 512
DOWNLOAD_URL = "https://www.clamav.net/downloads"


def windows_install_locations() -> list[str]:
    """Typical clamscan.exe locations of the official Windows installer / zip."""
    roots = []
    for var, default in (("ProgramFiles", r"C:\Program Files"), ("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        roots.append(os.environ.get(var) or default)
    roots.append(r"C:\Program Files")
    out: list[str] = []
    for root in roots:
        for sub in ("ClamAV", "ClamAV-x64", "ClamAV\\bin"):
            cand = str(Path(root) / sub / "clamscan.exe")
            if cand not in out:
                out.append(cand)
    for cand in (r"C:\ClamAV\clamscan.exe", r"C:\Tools\ClamAV\clamscan.exe"):
        if cand not in out:
            out.append(cand)
    return out


def default_install_locations() -> list[str]:
    if sys.platform == "win32":
        return windows_install_locations()
    return ["/usr/bin/clamscan", "/usr/local/bin/clamscan", "/opt/homebrew/bin/clamscan"]


def find_clamscan(configured: str | None) -> str | None:
    return find_tool(configured, TOOL_NAMES, default_install_locations())


# ---------------------------------------------------------------------------------------- database age


@dataclass
class CvdInfo:
    file: str
    build_time: datetime | None
    version: int | None
    signatures: int | None


def parse_cvd_header(head: bytes, file: str = "") -> CvdInfo | None:
    """Parse the 512-byte ASCII header of a ClamAV ``.cvd``/``.cld`` database.

    Format: ``ClamAV-VDB:<build time>:<version>:<sigs>:<flevel>:<md5>:<dsig>:<builder>:<build time secs>``;
    the human build time looks like ``16 Nov 2023 09-30 +0000``.
    """
    text = head[:CVD_HEADER_SIZE].decode("ascii", errors="replace").rstrip("\x00 \r\n")
    if not text.startswith("ClamAV-VDB:"):
        return None
    parts = text.split(":")
    build: datetime | None = None
    last = parts[-1].strip() if len(parts) >= 9 else ""
    if last.isdigit():
        try:
            build = datetime.fromtimestamp(int(last), UTC)
        except (OverflowError, OSError, ValueError):
            build = None
    if build is None and len(parts) > 1:
        raw = parts[1].strip()
        for fmt in ("%d %b %Y %H-%M %z", "%d %b %Y %H:%M %z", "%d %b %Y %H-%M", "%d %b %Y"):
            try:
                build = datetime.strptime(raw, fmt)
            except ValueError:
                continue
            if build.tzinfo is None:
                build = build.replace(tzinfo=UTC)
            break

    def _int(i: int) -> int | None:
        try:
            return int(parts[i])
        except (IndexError, ValueError):
            return None

    return CvdInfo(file=file, build_time=build, version=_int(2), signatures=_int(3))


def read_cvd_header(path: Path) -> CvdInfo | None:
    try:
        with path.open("rb") as fh:
            return parse_cvd_header(fh.read(CVD_HEADER_SIZE), path.name)
    except OSError:
        return None


_DBDIR_RE = re.compile(r"(?im)^\s*DatabaseDirectory\s+\"?([^\"\r\n]+?)\"?\s*$")


def database_dir_candidates(tool: str | None, configured: str = "") -> list[Path]:
    """Where the signature database probably is: settings, freshclam.conf, next to the tool, OS defaults."""
    cands: list[Path] = []
    if configured:
        cands.append(Path(configured).expanduser())
    conf_files: list[Path] = []
    if tool:
        tdir = Path(tool).resolve().parent
        conf_files += [tdir / "freshclam.conf", tdir / "conf" / "freshclam.conf", tdir.parent / "freshclam.conf"]
        cands += [tdir / "database", tdir.parent / "database"]
    conf_files += [Path("/etc/clamav/freshclam.conf"), Path("/etc/freshclam.conf"),
                   Path("/usr/local/etc/freshclam.conf")]
    for conf in conf_files:
        try:
            if conf.is_file():
                m = _DBDIR_RE.search(conf.read_text(encoding="utf-8", errors="replace")[:200_000])
                if m:
                    cands.insert(1 if configured else 0, Path(m.group(1).strip()))
        except OSError:
            continue
    if sys.platform == "win32":
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            if os.environ.get(var):
                cands.append(Path(os.environ[var]) / "ClamAV" / "database")
    else:
        cands += [Path("/var/lib/clamav"), Path("/usr/local/share/clamav"), Path("/opt/homebrew/var/lib/clamav")]
    seen: set[str] = set()
    out = []
    for c in cands:
        key = str(c).lower()
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def database_status(
    tool: str | None, configured: str = "", now: datetime | None = None, max_age_days: int = MAX_DB_AGE_DAYS
) -> tuple[str | None, CvdInfo | None, str]:
    """Return ``(database_dir, newest daily header, human detail)``; the detail warns when it is stale."""
    now = now or datetime.now(UTC)
    for d in database_dir_candidates(tool, configured):
        try:
            if not d.is_dir():
                continue
        except OSError:
            continue
        infos = [i for i in (read_cvd_header(d / n) for n in ("daily.cld", "daily.cvd")) if i is not None]
        if not infos:
            mains = [n for n in ("main.cld", "main.cvd") if (d / n).is_file()]
            if mains:
                return str(d), None, f"database {d}: daily signatures missing - run freshclam"
            continue
        dated = [i for i in infos if i.build_time is not None]
        best = max(dated, key=lambda i: i.build_time) if dated else infos[0]  # type: ignore[arg-type,return-value]
        if best.build_time is None:
            return str(d), best, f"database {d}: {best.file} version {best.version}, build date unknown"
        age = (now - best.build_time).total_seconds() / 86400
        detail = (
            f"database {best.file} v{best.version} from {best.build_time.date().isoformat()} "
            f"({max(0, int(age))} days old)"
        )
        if age > max_age_days:
            detail += f" - WARNING: older than {max_age_days} days, run freshclam to update"
        return str(d), best, detail
    return None, None, "signature database not found - run freshclam (see `cleancore clamav-help`)"


HELP_TEXT = f"""ClamAV (optional, free, GPL-2.0) adds tens of thousands of known-malware signatures to CleanCore.
CleanCore never bundles ClamAV or its signatures; you install them from the official site.

1. Download the Windows installer (.msi, x64) from {DOWNLOAD_URL}
   and install it (default folder: C:\\Program Files\\ClamAV).
2. In that folder, create freshclam.conf from conf_examples\\freshclam.conf.sample
   (delete the line that says "Example") and clamd.conf likewise if you want the daemon.
3. Open a terminal in the ClamAV folder and run:  freshclam.exe
   This downloads the signature database (main/daily/bytecode) into the database folder.
   Re-run freshclam regularly (CleanCore warns when the database is older than {MAX_DB_AGE_DAYS} days).
4. CleanCore finds clamscan.exe on PATH or in C:\\Program Files\\ClamAV automatically; otherwise set
   Settings -> Analysis tools -> ClamAV (clamscan). Check with:  cleancore engines

ClamAV scans run locally as a separate process; no file content is uploaded by CleanCore.
freshclam contacts the ClamAV mirrors (database.clamav.net) only when you run it.
"""


def parse_clamav_output(text: str) -> list[str]:
    """Return signature names from ``... FOUND`` lines."""
    sigs: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.endswith(" FOUND"):
            continue
        head = line[: -len(" FOUND")]
        if ": " not in head:
            continue
        sig = head.rsplit(": ", 1)[1].strip()
        if sig and sig not in sigs:
            sigs.append(sig[:200])
    return sigs


def classify_signature(sig: str) -> dict[str, Any]:
    """Map a ClamAV signature name to (kind, category, severity, confidence)."""
    low = sig.lower()
    if low.startswith("heuristics.") or ".heuristic" in low:
        return {
            "kind": "indicator",
            "category": ThreatCategory.OBFUSCATION if "encrypted" in low else ThreatCategory.MALFORMED,
            "severity": Severity.MEDIUM,
            "confidence": 0.5,
        }
    if low.startswith("pua.") or ".pua." in low:
        return {
            "kind": "indicator",
            "category": ThreatCategory.SIGNATURE,
            "severity": Severity.MEDIUM,
            "confidence": 0.6,
        }
    if "eicar" in low or ".test." in low:
        return {
            "kind": "detection",
            "category": ThreatCategory.TEST_SIGNATURE,
            "severity": Severity.HIGH,
            "confidence": 0.85,
        }
    category = ThreatCategory.SIGNATURE
    for token, cat in (
        ("downloader", ThreatCategory.DOWNLOADER),
        ("dropper", ThreatCategory.DROPPER),
        ("doc.", ThreatCategory.MACRO),
        ("xls.", ThreatCategory.MACRO),
        ("macro", ThreatCategory.MACRO),
        ("pdf.", ThreatCategory.EXPLOIT_DOCUMENT),
        ("virus", ThreatCategory.FILE_INFECTOR),
        ("trojan", ThreatCategory.TROJAN),
        ("script", ThreatCategory.SCRIPT),
    ):
        if token in low:
            category = cat
            break
    return {"kind": "detection", "category": category, "severity": Severity.HIGH, "confidence": 0.85}


class ClamAVEngine(Engine):
    name = "clamav"
    optional = True
    content_engine = False

    def _tool(self) -> str | None:
        return find_clamscan(self.settings.tools.clamscan)

    def _configured_db(self) -> str:
        return str(getattr(self.settings, "clamav_database_dir", "") or "")

    def available(self) -> tuple[bool, str | None, str | None]:
        if not self.settings.enable_clamav:
            return False, None, "ClamAV disabled in settings"
        tool = self._tool()
        if not tool:
            return False, None, (
                "ClamAV (clamscan) not found; optional, install from clamav.net (see `cleancore clamav-help`)"
            )
        _dbdir, info, db_detail = database_status(tool, self._configured_db())
        version = f"daily {info.version}" if info is not None and info.version is not None else None
        return True, version, f"{tool}; {db_detail}"

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.path is not None

    def run(self, ctx: ScanContext) -> list[Finding]:
        tool = self._tool()
        if ctx.path is None:
            return []
        if not self.settings.enable_clamav:
            raise EngineError("ClamAV disabled in settings")
        if not tool:
            raise EngineError("ClamAV (clamscan) executable not found")
        try:
            argv = [tool, "--no-summary", "--stdout"]
            if self._configured_db():
                argv.append("--database=" + path_arg(self._configured_db()))
            argv.append(path_arg(ctx.path))
            proc = run_tool(argv, ok_returncodes=(0, 1))
        except ToolError as exc:
            ctx.details["clamav"] = {"error": str(exc)[:500], "tool": Path(tool).name}
            raise EngineError(f"ClamAV could not analyze the file: {exc}") from exc
        sigs = parse_clamav_output(proc.stdout)
        ctx.details["clamav"] = {"tool": Path(tool).name, "returncode": proc.returncode, "signatures": sigs}
        return clamav_findings(ctx, sigs)


def clamav_findings(ctx: ScanContext, sigs: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for sig in sigs:
        c = classify_signature(sig)
        findings.append(
            ctx.finding(
                source="clamav",
                category=c["category"],
                kind=c["kind"],
                severity=c["severity"],
                confidence=c["confidence"],
                title=f"ClamAV: {sig}",
                description=(
                    f"ClamAV reported signature {sig}. ClamAV does not say where in the file the match is."
                ),
                evidence={"signature": sig},
                location="file",
                recommended_action="Quarantine the file and review the other findings."
                if c["kind"] == "detection"
                else "",
            )
        )
    return findings
