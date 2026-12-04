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
    g = sub.add_parser("gui", help="start the desktop application")
    g.set_defaults(fn=lambda _a: __import__("cleancore.ui.main_window", fromlist=["run"]).run())
    args = p.parse_args(argv)
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
