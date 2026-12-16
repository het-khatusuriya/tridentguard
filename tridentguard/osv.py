from __future__ import annotations

import asyncio
import re

import httpx

from . import store
from .models import Finding, Package, Severity

OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
_ECO = {"PyPI": "PyPI", "npm": "npm", "Go": "Go", "crates.io": "crates.io"}
_EDITABLE = ("requirements", "constraints", "package.json")
_KEEP = ("id", "summary", "aliases", "affected", "database_specific", "severity", "published")


def _vtuple(v: str) -> tuple:
    parts = re.findall(r"\d+|[a-zA-Z]+", v.lstrip("v"))
    return tuple(int(p) if p.isdigit() else -1 for p in parts)


def _jump(cur: str | None, new: str) -> str:
    """How big the upgrade is, so a reviewer knows whether to expect breakage."""
    a = [x for x in _vtuple(cur or "0") if x >= 0] + [0, 0, 0]
    b = [x for x in _vtuple(new) if x >= 0] + [0, 0, 0]
    if b[0] != a[0]:
        return "major"
    if b[1] != a[1]:
        return "minor"
    return "patch"


def _severity(vuln: dict) -> Severity:
    if str(vuln.get("id", "")).startswith("MAL-"):
        return Severity.CRITICAL
    s = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if s == "moderate":
        return Severity.MEDIUM
    if s in ("critical", "high", "medium", "low"):
        return Severity(s)
    for sev in vuln.get("severity") or []:
        m = re.search(r"CVSS:3\.\d/.*", sev.get("score", ""))
        if m and "/A:H" in m.group(0) and "/AV:N" in m.group(0):
            return Severity.HIGH
    return Severity.MEDIUM


def _min_fix_above(vuln: dict, pkg: Package) -> str | None:
    """Smallest 'fixed' version greater than the installed one for this package."""
    cur = _vtuple(pkg.version or "0")
    best = None
    for aff in vuln.get("affected") or []:
        if (aff.get("package") or {}).get("name", "").lower() != pkg.name.lower():
            continue
        for r in aff.get("ranges") or []:
            for ev in r.get("events") or []:
                fx = ev.get("fixed")
                if fx and _vtuple(fx) > cur and (best is None or _vtuple(fx) < _vtuple(best)):
                    best = fx
    return best


def _slim(v: dict) -> dict:
    out = {k: v.get(k) for k in _KEEP}
    out["details"] = (v.get("details") or "")[:400]
    return out


async def _query(client: httpx.AsyncClient, p: Package) -> list[dict]:
    key = f"pkg:{p.ecosystem}:{p.name}:{p.version}"
    hit = store.cache_get(key)
    if hit is not None:
        return hit
    body = {"package": {"name": p.name, "ecosystem": _ECO[p.ecosystem]}, "version": p.version}
    vulns: list[dict] = []
    token = None
    for _ in range(5):  # pages
        if token:
            body["page_token"] = token
        r = await client.post(OSV_QUERY, json=body, timeout=30)
        r.raise_for_status()
        data = r.json()
        vulns += [_slim(v) for v in data.get("vulns") or []]
        token = data.get("next_page_token")
        if not token:
            break
    store.cache_put(key, vulns)
    return vulns


def _dedupe(vulns: list[dict]) -> list[dict]:
    seen, out = set(), []
    for v in vulns:
        names = {v["id"], *(v.get("aliases") or [])}
        if names & seen:
            continue
        seen |= names
        out.append(v)
    return out


async def _prefilter(client: httpx.AsyncClient, pkgs: list[Package]) -> set[int]:
    """One batch call tells us which packages have any advisory at all, so clean
    packages (the vast majority in a lockfile) never need a detail query."""
    hits: set[int] = set()
    for start in range(0, len(pkgs), 500):
        chunk = pkgs[start:start + 500]
        body = {"queries": [{"package": {"name": p.name, "ecosystem": _ECO[p.ecosystem]}, "version": p.version}
                            for p in chunk]}
        try:
            r = await client.post(OSV_BATCH, json=body, timeout=30)
            r.raise_for_status()
            results = r.json().get("results", [])
        except (httpx.HTTPError, ValueError):
            hits.update(range(start, start + len(chunk)))   # unknown: query them individually
            continue
        for i, res in enumerate(results):
            if res.get("vulns"):
                hits.add(start + i)
            else:
                p = chunk[i]
                store.cache_put(f"pkg:{p.ecosystem}:{p.name}:{p.version}", [])
    return hits


async def check(packages: list[Package], client: httpx.AsyncClient | None = None) -> list[Finding]:
    pinned = [p for p in packages if p.version and p.ecosystem in _ECO]
    if not pinned:
        return []
    own = client is None
    client = client or httpx.AsyncClient()
    sem = asyncio.Semaphore(8)

    async def one(p: Package):
        async with sem:
            try:
                return p, await _query(client, p)
            except (httpx.HTTPError, ValueError):
                return p, None

    try:
        uncached = [i for i, p in enumerate(pinned)
                    if store.cache_get(f"pkg:{p.ecosystem}:{p.name}:{p.version}") is None]
        if len(uncached) > 20:
            await _prefilter(client, [pinned[i] for i in uncached])
        results = await asyncio.gather(*(one(p) for p in pinned))
    finally:
        if own:
            await client.aclose()

    findings: list[Finding] = []
    for p, vulns in results:
        if vulns is None:
            findings.append(Finding("vuln", Severity.INFO, f"{p.name}: OSV lookup failed",
                                    "The advisory database could not be reached for this package; "
                                    "re-run the scan.", p.source, p.line, package=p.name, version=p.version))
            continue
        unique = _dedupe(vulns)
        if not unique:
            continue
        worst = max((_severity(v) for v in unique), key=lambda s: s.rank)
        fixes = [fx for v in unique if (fx := _min_fix_above(v, p))]
        target = max(fixes, key=_vtuple) if fixes else None
        unique.sort(key=lambda v: -_severity(v).rank)
        top = unique[0]
        n = len(unique)
        cves = sorted({a for v in unique for a in (v.get("aliases") or []) if a.startswith("CVE")})
        editable = p.source.rsplit("/", 1)[-1].lower().startswith(_EDITABLE)
        findings.append(Finding(
            "vuln", worst,
            f"{p.name} {p.version} has {n} known vulnerabilit{'y' if n == 1 else 'ies'}",
            (top.get("summary") or top.get("details") or "").strip()[:300],
            p.source, p.line, package=p.name, version=p.version,
            ids=[v["id"] for v in unique],
            fix=f"Upgrade to {target}" if target else None, fixable=bool(target) and editable,
            data={"fixed": target, "ecosystem": p.ecosystem, "dev": p.dev, "cves": cves[:60],
                  "jump": _jump(p.version, target) if target else None,
                  "worst_id": top["id"], "unfixed": len(unique) - len(fixes)},
        ))
    return findings
