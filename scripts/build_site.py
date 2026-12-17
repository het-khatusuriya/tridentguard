"""Render the dashboard as static files for GitHub Pages.

python scripts/build_site.py out/ owner/repo [owner/repo ...]
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sys
import time
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tridentguard import __version__, export, fixes  # noqa: E402
from tridentguard.explain import summarize  # noqa: E402
from tridentguard.fetch import RepoError, snapshot  # noqa: E402
from tridentguard.policy import DEFAULT_POLICY  # noqa: E402
from tridentguard.scan import scan_snapshot, to_dict  # noqa: E402

WEB = Path(__file__).resolve().parents[1] / "tridentguard" / "web"
ROOT = "/tridentguard/"


async def render_one(repo: str) -> dict | None:
    import httpx
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        t0 = time.perf_counter()
        try:
            snap = await snapshot(repo, client)
        except RepoError as e:
            print(f"skip {repo}: {e}", file=sys.stderr)
            return None
        fetch = time.perf_counter() - t0
        report = await scan_snapshot(snap, None, client)
    report.timings["fetch"] = fetch
    report.timings["total"] += fetch
    d = to_dict(report)
    d["id"] = repo.lower().replace("/", "--")
    d["summary"] = (await summarize(report)).model_dump()
    plan = await fixes.plan(report)
    d["fix"] = {"actions": [{"describe": a.describe, "file": a.file} for a in plan.actions],
                "skipped": plan.skipped, "diff": plan.diff(snap.manifests)}
    d["pr_allowed"], d["pr_url"] = False, None
    return d


async def main(out: Path, repos: list[str]) -> None:
    env = Environment(loader=FileSystemLoader(str(WEB / "templates")), autoescape=True)
    ctx = {"version": __version__, "root": ROOT, "static": True}
    if out.exists():
        shutil.rmtree(out)
    (out / "r").mkdir(parents=True)
    shutil.copytree(WEB / "static", out / "static")
    (out / "policy.yml").write_text(DEFAULT_POLICY, encoding="utf-8")
    (out / ".nojekyll").write_text("")
    recent = []
    seen: set[str] = set()
    repos = [r for r in repos if r and not (r.lower() in seen or seen.add(r.lower()))]
    for repo in repos:
        d = await render_one(repo)
        if not d:
            continue
        rid = d["id"]
        (out / "r" / rid).mkdir()
        page = env.get_template("report.html").render(r=d, base="", **ctx)
        (out / "r" / rid / "index.html").write_text(page, encoding="utf-8")
        (out / "r" / f"{rid}.json").write_text(json.dumps(d, indent=1), encoding="utf-8")
        (out / "r" / f"{rid}.sbom.json").write_text(json.dumps(export.sbom(d), indent=1), encoding="utf-8")
        (out / "r" / f"{rid}.sarif").write_text(json.dumps(export.sarif(d), indent=1), encoding="utf-8")
        recent.append({"id": rid, "repo": d["repo"], "verdict": d["verdict"], "score": d["score"]})
        print(f"{d['verdict']:5} {repo} {len(d['findings'])} findings {d['timings']['total']:.1f}s")
    (out / "index.html").write_text(env.get_template("index.html").render(recent=recent, **ctx), encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2:]))
