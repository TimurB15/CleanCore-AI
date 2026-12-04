"""Command line interface: `cleancore clean <file>` / `cleancore analyze <file>` / `cleancore engines`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _service(args):
    from cleancore.core.config import Settings
    from cleancore.core.orchestrator import CleanCoreService

    settings = Settings.load()
    if getattr(args, "output", None):
        settings.output_dir = str(Path(args.output).resolve())
    return CleanCoreService(settings)


def cmd_engines(args) -> int:
    from cleancore.core.config import Settings
    from cleancore.core.orchestrator import Analyzer

    for st in Analyzer(Settings.load()).engine_statuses():
        mark = "available" if st.available else "missing"
        print(f"{st.name:<14} {mark:<10} {st.version or '':<12} {st.detail or ''}")
    return 0


def cmd_analyze(args) -> int:
    svc = _service(args)
    result = svc.analyze(args.file)
    if args.json:
        print(result.model_dump_json(indent=2))
        return 0
    print(f"{result.identity.name}  {result.identity.file_type}  sha256={result.identity.sha256}")
    print(f"Verdict: {result.verdict.value}  (score {result.score}/100)")
    for f in sorted(result.findings, key=lambda f: -int(f.severity)):
        print(f"  [{f.severity.name:<8}] {f.kind:<9} {f.source:<10} {f.location or '':<28} {f.title}")
    return 0


def cmd_clean(args) -> int:
    from cleancore.core.policy import Approval, PolicyViolation
    from cleancore.recovery.models import RecoveryOutcome

    svc = _service(args)
    report = svc.clean(args.file)
    plan = report.plan
    if plan.outcome == RecoveryOutcome.UNCERTAIN and args.approve_uncertain:
        try:
            report = svc.clean(args.file, approval=Approval(plan_id=plan.id, approved_by="user",
                                                            note="--approve-uncertain on command line"))
        except PolicyViolation as exc:
            print(f"Refused: {exc}")
            return 2
        plan = report.plan
    print(f"Verdict:  {report.result.verdict.value}")
    print(f"Outcome:  {plan.outcome.value}  ({plan.strategy or 'no strategy'})")
    for line in plan.rationale:
        print(f"  - {line}")
    rec = report.recovery
    if rec is not None:
        print(f"Result:   {'SUCCESS' if rec.success else 'FAILED'} - {rec.message}")
        if rec.output_path:
            print(f"Output:   {rec.output_path}")
            print(f"Verified: {rec.verified}")
    elif plan.outcome == RecoveryOutcome.UNCERTAIN:
        print("Needs approval: re-run with --approve-uncertain to produce an UNVERIFIED copy.")
    if report.quarantine_id:
        print(f"Original preserved in quarantine as {report.quarantine_id}")
    print(f"Report:   {report.report_html}")
    if args.json:
        print(json.dumps({"outcome": plan.outcome.value,
                          "output": str(rec.output_path) if rec and rec.output_path else None}))
    return 0 if (rec and rec.success) or plan.outcome == RecoveryOutcome.NOT_NEEDED else 2


def cmd_baseline(args) -> int:
    """Register known-good copies so an infected file with the same identity can later be restored."""
    svc = _service(args)
    for f in args.files:
        try:
            rec = svc.vault.register(f, note=args.note or "", analyzer=svc.analyzer)
        except Exception as exc:  # noqa: BLE001 - report per file and continue
            print(f"Refused {f}: {exc}")
            continue
        svc.audit.record("baseline_register", path=str(f), sha256=rec.sha256)
        print(f"Registered {f}  sha256={rec.sha256}")
    return 0


def _pack_manager():
    from cleancore.detection.rule_packs import RulePackManager

    return RulePackManager()


def cmd_rules_list(args) -> int:
    from cleancore.detection import yara_engine

    packs = _pack_manager().list_packs()
    if not packs:
        print("No rule packs installed. Built-in CleanCore rules only.")
        print("Install one with `cleancore rules update-yara-forge` or `cleancore rules install <zip> --name X`.")
        return 0
    for info in packs:
        print(f"{info.name}: {info.rule_count} rules in {info.rule_files} file(s)")
        if info.version or info.installed_at:
            print(f"  version {info.version or '-'}  installed {info.installed_at or '-'}")
        if info.source_url:
            print(f"  source  {info.source_url}")
        if info.archive_sha256:
            print(f"  sha256  {info.archive_sha256}")
        if info.license_note:
            print(f"  license {info.license_note}")
        if getattr(args, "compile", False):
            print(f"  compile {yara_engine.load_pack(Path(info.path)).summary()}")
    return 0


def _print_installed(info, mgr) -> None:
    print(f"Installed rule pack {info.name}: {info.rule_count} rules in {info.rule_files} file(s)")
    print(f"  archive sha256 {info.archive_sha256}")
    try:
        print(f"  compile check  {mgr.compile_report(info.name).summary()}")
    except Exception as exc:  # noqa: BLE001 - the pack is installed; compile problems are informational
        print(f"  compile check failed: {exc}")


def cmd_rules_install(args) -> int:
    from cleancore.detection.rule_packs import RulePackError

    mgr = _pack_manager()
    try:
        info = mgr.install_from_zip(args.zip, name=args.name, source_url=args.source or "",
                                    version=args.version or "", license_note=args.license or "")
    except RulePackError as exc:
        print(f"Refused: {exc}")
        return 2
    _print_installed(info, mgr)
    return 0


def cmd_rules_update_yara_forge(args) -> int:
    from cleancore.detection.rule_packs import YARA_FORGE_API, YARA_FORGE_LICENSE_NOTE, RulePackError

    print(f"Downloading the YARA Forge '{args.tier}' rule package (explicit user request).")
    print(f"  release info: {YARA_FORGE_API}")
    print("  nothing is uploaded; only the rule zip is downloaded over HTTPS from github.com.")
    print(f"  {YARA_FORGE_LICENSE_NOTE}")
    mgr = _pack_manager()
    try:
        info = mgr.download_yara_forge(args.tier, progress=lambda m: print(f"  {m}"))
    except RulePackError as exc:
        print(f"Failed: {exc}")
        return 2
    print(f"  release {info.version}  from {info.source_url}")
    _print_installed(info, mgr)
    return 0


def cmd_rules_remove(args) -> int:
    from cleancore.detection.rule_packs import RulePackError

    try:
        removed = _pack_manager().remove(args.name)
    except RulePackError as exc:
        print(f"Refused: {exc}")
        return 2
    print(f"Removed rule pack {args.name}." if removed else f"No rule pack named {args.name}.")
    return 0 if removed else 1


def cmd_clamav_help(args) -> int:
    from cleancore.core.config import Settings
    from cleancore.detection.clamav_engine import HELP_TEXT, database_status, find_clamscan

    print(HELP_TEXT)
    settings = Settings.load()
    tool = find_clamscan(settings.tools.clamscan)
    print(f"clamscan found: {tool}" if tool else "clamscan: not found")
    if tool:
        print(database_status(tool, settings.clamav_database_dir)[2])
    return 0


def _add_rules_parser(sub) -> None:
    r = sub.add_parser("rules", help="manage third-party YARA rule packs (user-installed)")
    rs = r.add_subparsers(dest="rules_cmd", required=True)
    ls = rs.add_parser("list", help="list installed rule packs")
    ls.add_argument("--compile", action="store_true", help="also compile each pack and report skipped rules")
    ls.set_defaults(fn=cmd_rules_list)
    ins = rs.add_parser("install", help="install a rule pack from a local zip of .yar/.yara files")
    ins.add_argument("zip")
    ins.add_argument("--name", required=True)
    ins.add_argument("--source", default="", help="where the zip came from (recorded in pack.json)")
    ins.add_argument("--version", default="")
    ins.add_argument("--license", default="", help="license note of the rules (recorded in pack.json)")
    ins.set_defaults(fn=cmd_rules_install)
    up = rs.add_parser("update-yara-forge", help="download the latest YARA Forge release from GitHub (HTTPS)")
    up.add_argument("--tier", choices=["core", "extended", "full"], default="core")
    up.set_defaults(fn=cmd_rules_update_yara_forge)
    rm = rs.add_parser("remove", help="remove an installed rule pack")
    rm.add_argument("name")
    rm.set_defaults(fn=cmd_rules_remove)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cleancore", description="CleanCore AI - analysis and verifiable recovery")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("engines", help="list analysis engines and availability").set_defaults(fn=cmd_engines)
    a = sub.add_parser("analyze", help="analyze a file (read-only)")
    a.add_argument("file")
    a.add_argument("--json", action="store_true")
    a.set_defaults(fn=cmd_analyze)
    c = sub.add_parser("clean", help="analyze and produce a verified clean copy when possible")
    c.add_argument("file")
    c.add_argument("-o", "--output", help="output folder (default from settings)")
    c.add_argument("--approve-uncertain", action="store_true",
                   help="explicitly approve an UNCERTAIN plan; output is marked unverified")
    c.add_argument("--json", action="store_true")
    c.set_defaults(fn=cmd_clean)
    b = sub.add_parser("baseline", help="register known-good copies of files (used by trusted restore)")
    b.add_argument("files", nargs="+")
    b.add_argument("--note", default="")
    b.set_defaults(fn=cmd_baseline)
    _add_rules_parser(sub)
    sub.add_parser("clamav-help", help="how to install ClamAV and update its signatures").set_defaults(
        fn=cmd_clamav_help)
    g = sub.add_parser("gui", help="start the desktop application")
    g.set_defaults(fn=lambda _a: __import__("cleancore.ui.main_window", fromlist=["run"]).run())
    args = p.parse_args(argv)
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
