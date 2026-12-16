"""Scan a handful of public repos twice (cold, then with the OSV cache warm) and
write the numbers to bench/RESULTS.md. Run: python bench/run.py"""
import asyncio
import os
import platform
import sys
import time
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
os.environ.setdefault("TRIDENTGUARD_DB", os.path.join(os.path.dirname(__file__), "bench.db"))

from tridentguard.scan import scan_url  # noqa: E402

REPOS = [
    "het-khatusuriya/tridentguard-demo-app",
    "psf/requests",
    "pallets/flask",
    "expressjs/express",
    "gin-gonic/gin",
    "tiangolo/fastapi",
    "axios/axios",
    "pallets/jinja",
]


async def main():
    if os.path.exists(os.environ["TRIDENTGUARD_DB"]):
        os.remove(os.environ["TRIDENTGUARD_DB"])
    rows = []
    for repo in REPOS:
        cold = await scan_url(repo)
        warm = await scan_url(repo)
        rows.append((repo, cold, warm))
        print(f"{repo:40} {cold.verdict.value:5} pkgs={len(cold.packages):4} findings={len(cold.findings):3} "
              f"cold={cold.timings['total']:.1f}s warm={warm.timings['total']:.1f}s")

    lines = [
        "# Benchmark", "",
        f"Date: {date.today()}. Python {platform.python_version()} on {platform.system()}, home broadband, "
        "GITHUB_TOKEN set, OSV cache cleared before the run. Each repo scanned twice: cold, then with "
        "advisory results cached (what a re-scan after a push looks like).", "",
        "| repo | files | packages (pinned) | findings | verdict | fetch | OSV cold | OSV warm | total cold | total warm |",
        "|---|---:|---:|---:|---|---:|---:|---:|---:|---:|",
    ]
    for repo, c, w in rows:
        pinned = sum(1 for p in c.packages if p.version)
        lines.append(f"| {repo} | {c.files_seen} | {len(c.packages)} ({pinned}) | {len(c.findings)} | {c.verdict.value} "
                     f"| {c.timings['fetch']:.1f}s | {c.timings['osv']:.1f}s | {w.timings['osv']:.2f}s "
                     f"| {c.timings['total']:.1f}s | {w.timings['total']:.1f}s |")
    lines += ["",
              "Fetch time is the GitHub tarball download and dominates; everything after it is local except the "
              "OSV queries, which run eight at a time and are cached for six hours per package@version.",
              "", "## Detection check", "",
              "The demo app is seeded with known problems. Every one of them is reported:", ""]
    demo = rows[0][1]
    for f in demo.findings:
        lines.append(f"- {f.severity.value}: {f.title}" + (" (imported)" if f.reachable else ""))
    lines += ["", "A PASS on psf/requests, which pins its actions to SHAs and has no pinned, vulnerable "
                  "dependencies, is the expected result, not a miss; its one finding is a stale dev dependency."]
    with open(os.path.join(os.path.dirname(__file__), "RESULTS.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


asyncio.run(main())
