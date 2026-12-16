from __future__ import annotations

import argparse
import asyncio
import json
import sys

from . import export, fixes
from .explain import summarize
from .fetch import RepoError, local_snapshot, snapshot
from .models import Report, Verdict
from .scan import scan_snapshot, to_dict

_COLORS = {"PASS": "\033[32m", "WARN": "\033[33m", "BLOCK": "\033[31m"}
_RESET = "\033[0m"


def _print(report: Report, summary, use_color: bool) -> None:
    c = _COLORS[report.verdict.value] if use_color else ""
    r = _RESET if use_color else ""
    print(f"{c}{report.verdict.value}{r}  {report.repo} @ {report.commit[:10]}  score {report.score()}/100  "
          f"{len(report.packages)} packages, {len(report.findings)} findings, {report.timings['total']:.1f}s")
    print()
    if summary:
        print(summary.headline)
        print(summary.risk)
        print()
    for f in report.findings:
        tag = ""
        if f.reachable is True:
            tag = " [imported]"
        elif f.reachable is False:
            tag = " [not imported]"
        if f.data.get("kev"):
            tag += " [EXPLOITED]"
        elif f.data.get("epss", 0) >= 0.1:
            tag += f" [epss {f.data['epss']:.0%}]"
        where = f"{f.file}:{f.line}" if f.line else f.file
        print(f"  {f.severity.value.upper():<9} {f.title}{tag}")
        print(f"            {where}" + (f"  ->  {f.fix}" if f.fix else ""))
    if report.rules:
        print()
        for rr in report.rules:
            print(f"  rule {rr.rule}: {rr.action} ({len(rr.matched)} matched)")


async def _run(args) -> int:
    try:
        if args.target.startswith(("http", "github.com")) or ("/" in args.target and not args.target.startswith(".")
                                                              and len(args.target.split("/")) == 2):
            snap = await snapshot(args.target)
        else:
            snap = local_snapshot(args.target)
    except RepoError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    policy = open(args.policy).read() if args.policy else None
    report = await scan_snapshot(snap, policy)
    summary = await summarize(report) if not args.no_explain else None

    if args.json:
        d = to_dict(report)
        d["summary"] = summary.model_dump() if summary else None
        print(json.dumps(d, indent=2))
    else:
        _print(report, summary, sys.stdout.isatty())

    if args.diff:
        plan = await fixes.plan(report)
        print()
        print(plan.diff(snap.manifests) or "(no automatic fixes)")
    if args.sbom:
        with open(args.sbom, "w") as fh:
            json.dump(export.sbom(to_dict(report)), fh, indent=2)
    if args.sarif:
        with open(args.sarif, "w") as fh:
            json.dump(export.sarif(to_dict(report)), fh, indent=2)

    order = ["PASS", "WARN", "BLOCK"]
    if args.fail_on and order.index(report.verdict.value) >= order.index(args.fail_on.upper()):
        return 1
    return 0


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="tridentguard", description="Scan a repo's supply chain and get a verdict.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a GitHub repo (owner/repo or URL) or a local directory")
    s.add_argument("target")
    s.add_argument("--policy", help="path to a tridentguard.yml to use instead of the repo's")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--diff", action="store_true", help="print the automatic fix as a unified diff")
    s.add_argument("--fail-on", choices=["warn", "block"], help="exit 1 at this verdict or worse")
    s.add_argument("--sbom", metavar="FILE", help="write a CycloneDX 1.5 SBOM")
    s.add_argument("--sarif", metavar="FILE", help="write SARIF for GitHub code scanning")
    s.add_argument("--no-explain", action="store_true")
    s.set_defaults(fn=_run)
    w = sub.add_parser("serve", help="run the web dashboard")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("tridentguard.web.app:app", host=args.host, port=args.port)
        return
    sys.exit(asyncio.run(args.fn(args)))


if __name__ == "__main__":
    main()
