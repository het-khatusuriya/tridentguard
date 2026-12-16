from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from pathlib import Path

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__, export, fixes, store
from ..explain import summarize
from ..fetch import RepoError, parse_url, snapshot
from ..scan import scan_snapshot, to_dict

_HERE = Path(__file__).resolve().parent
app = FastAPI(title="TridentGuard", version=__version__, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=str(_HERE / "static")), name="static")
templates = Jinja2Templates(directory=str(_HERE / "templates"))

PR_ALLOW = {r.strip().lower() for r in os.environ.get("TRIDENTGUARD_PR_ALLOW", "").split(",") if r.strip()}
RATE = int(os.environ.get("TRIDENTGUARD_RATE", "12"))   # scans per IP per 10 minutes
_hits: dict[str, deque] = defaultdict(deque)
_snapshots: dict[str, dict] = {}   # report id -> manifest files, kept in memory for fix previews


def _throttle(request: Request) -> None:
    ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "?").split(",")[0]
    q = _hits[ip]
    now = time.time()
    while q and now - q[0] > 600:
        q.popleft()
    if len(q) >= RATE:
        raise HTTPException(429, "Too many scans from this address; try again in a few minutes.")
    q.append(now)


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self'"
    return resp


@app.get("/healthz")
async def healthz():
    return {"ok": True, "version": __version__}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html", {
        "recent": store.recent_reports(10), "version": __version__, "root": "/",
    })


async def _scan(url: str) -> dict:
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        t0 = time.perf_counter()
        snap = await snapshot(url, client)
        fetch = time.perf_counter() - t0
        report = await scan_snapshot(snap, None, client)
    report.timings["fetch"] = fetch
    report.timings["total"] += fetch
    summary = await summarize(report)
    plan = await fixes.plan(report)
    d = to_dict(report)
    d["summary"] = summary.model_dump()
    d["fix"] = {"actions": [{"describe": a.describe, "file": a.file} for a in plan.actions],
                "skipped": plan.skipped, "diff": plan.diff(snap.manifests)}
    d["pr_allowed"] = snap.full_name.lower() in PR_ALLOW and bool(os.environ.get("GITHUB_TOKEN"))
    d["pr_url"] = None
    store.save_report(d["id"], snap.full_name, d)
    _snapshots[d["id"]] = {"files": snap.manifests, "repo": snap.full_name, "ref": snap.ref}
    return d


@app.post("/scan")
async def scan(request: Request, repo: str = Form(...)):
    _throttle(request)
    try:
        parse_url(repo)
        d = await _scan(repo)
    except RepoError as e:
        return templates.TemplateResponse(request, "index.html", {
            "recent": store.recent_reports(10), "error": str(e), "repo": repo, "version": __version__, "root": "/",
        }, status_code=400)
    except httpx.HTTPError as e:
        return templates.TemplateResponse(request, "index.html", {
            "recent": store.recent_reports(10), "error": f"Upstream error: {e.__class__.__name__}",
            "repo": repo, "version": __version__, "root": "/",
        }, status_code=502)
    return RedirectResponse(f"/r/{d['id']}", status_code=303)


@app.get("/r/{rid}.sbom.json")
async def report_sbom(rid: str):
    d = store.load_report(rid)
    if not d:
        raise HTTPException(404)
    return JSONResponse(export.sbom(d), media_type="application/vnd.cyclonedx+json")


@app.get("/r/{rid}.json")
async def report_json(rid: str):
    d = store.load_report(rid)
    if not d:
        raise HTTPException(404)
    return JSONResponse(d)


@app.get("/r/{rid}.sarif")
async def report_sarif(rid: str):
    d = store.load_report(rid)
    if not d:
        raise HTTPException(404)
    return JSONResponse(export.sarif(d), media_type="application/sarif+json")


@app.get("/r/{rid}", response_class=HTMLResponse)
async def report(request: Request, rid: str):
    d = store.load_report(rid)
    if not d:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "report.html", {
        "r": d, "version": __version__, "root": "/", "base": str(request.base_url).rstrip("/")})


@app.post("/r/{rid}/pr")
async def make_pr(request: Request, rid: str):
    d = store.load_report(rid)
    snap = _snapshots.get(rid)
    if not d or not snap:
        raise HTTPException(404, "Report expired; run the scan again.")
    if not d.get("pr_allowed"):
        raise HTTPException(403, "Pull requests are only enabled for allow-listed repositories.")
    if d.get("pr_url"):
        return RedirectResponse(d["pr_url"], status_code=303)
    from ..models import Finding, Report, Severity, Verdict  # rebuild enough of the report for the planner
    findings = [Finding(**{**f, "severity": Severity(f["severity"])}) for f in d["findings"]]
    rep = Report(d["repo"], d["ref"], d["commit"], [], findings, [], Verdict(d["verdict"]), d["timings"])
    plan = await fixes.plan(rep)
    changed = plan.rewrite(snap["files"])
    if not changed:
        raise HTTPException(400, "Nothing to change.")
    url = await fixes.open_pr(snap["repo"], snap["ref"], snap["files"], changed,
                              f"TridentGuard: fix {len(plan.actions)} supply-chain findings",
                              fixes.pr_body(rep, plan, d.get("summary")))
    d["pr_url"] = url
    store.save_report(rid, d["repo"], d)
    return RedirectResponse(f"/r/{rid}", status_code=303)


@app.get("/api/scan")
async def api_scan(request: Request, repo: str):
    _throttle(request)
    try:
        return JSONResponse(await _scan(repo))
    except RepoError as e:
        raise HTTPException(400, str(e))


_BADGE = """<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="tridentguard: {v}">
<rect width="{w}" height="20" rx="3" fill="#555"/><rect x="84" width="{w2}" height="20" rx="3" fill="{c}"/>
<rect x="84" width="4" height="20" fill="{c}"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">
<text x="42" y="14">tridentguard</text><text x="{x}" y="14">{v}</text></g></svg>"""


@app.get("/badge/{owner}/{repo}.svg")
async def badge(request: Request, owner: str, repo: str):
    full = f"{owner}/{repo}"
    recent = [r for r in store.recent_reports(200) if r["repo"].lower() == full.lower()]
    if recent and time.time() - recent[0]["created_at"] < 3600:
        v = recent[0]["verdict"]
    else:
        _throttle(request)
        try:
            v = (await _scan(full))["verdict"]
        except (RepoError, httpx.HTTPError):
            v = "ERROR"
    color = {"PASS": "#2e8b57", "WARN": "#c58a00", "BLOCK": "#b23a3a"}.get(v, "#777")
    w2 = 12 + 7 * len(v)
    svg = _BADGE.format(w=84 + w2, w2=w2, x=84 + w2 / 2, v=v, c=color)
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "max-age=600"})


@app.get("/policy.yml", response_class=PlainTextResponse)
async def default_policy():
    from ..policy import DEFAULT_POLICY
    return DEFAULT_POLICY
