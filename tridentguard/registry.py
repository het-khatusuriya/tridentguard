"""What the registry knows about a package that the advisory database doesn't:
is it deprecated, yanked, abandoned, brand new, does it run code on install,
and what licence does it carry. Direct dependencies only; the lockfile tree
is covered by OSV and this would be hundreds of extra requests."""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone

import httpx

from . import store
from .models import Finding, Package, Severity
from .osv import _vtuple
from .typosquat import popular

TTL = 6 * 3600
MAX_PACKAGES = 80
_COPYLEFT = re.compile(r"\b(A?GPL|SSPL|EUPL|CC-BY-SA|OSL)\b", re.I)
_UA = {"User-Agent": "tridentguard (https://github.com/het-khatusuriya/tridentguard)"}


def _date(s: str | None) -> str | None:
    return s[:10] if s and len(s) >= 10 else None


def _days_since(s: str | None) -> int | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - d).days


def _behind(cur: str | None, latest: str | None) -> str | None:
    if not cur or not latest:
        return None
    a = [x for x in _vtuple(cur) if x >= 0] + [0, 0, 0]
    b = [x for x in _vtuple(latest) if x >= 0] + [0, 0, 0]
    if b[:3] <= a[:3]:
        return "current"
    if b[0] > a[0]:
        n = b[0] - a[0]
        return f"{n} major" if n > 1 else "major"
    return "minor" if b[1] > a[1] else "patch"


def _pypi_license(info: dict) -> str | None:
    if info.get("license_expression"):
        return info["license_expression"]
    for c in info.get("classifiers") or []:
        if c.startswith("License :: OSI Approved :: "):
            return c.rsplit(" :: ", 1)[-1].replace(" License", "")
    lic = (info.get("license") or "").strip()
    return lic if 0 < len(lic) <= 40 and "\n" not in lic else None


async def _pypi(client: httpx.AsyncClient, p: Package) -> dict:
    r = await client.get(f"https://pypi.org/pypi/{p.name}/json", headers=_UA, timeout=15)
    if r.status_code != 200:
        return {}
    d = r.json()
    info, releases = d.get("info") or {}, d.get("releases") or {}
    uploads = {v: min((f.get("upload_time_iso_8601") or "9" for f in files), default=None)
               for v, files in releases.items() if files}
    latest = info.get("version")
    mine = releases.get(p.version or "") or []
    return {
        "latest": latest, "released": _date(uploads.get(latest)),
        "first": _date(min((t for t in uploads.values() if t), default=None)),
        "license": _pypi_license(info),
        "yanked": bool(mine) and all(f.get("yanked") for f in mine),
    }


async def _npm(client: httpx.AsyncClient, p: Package) -> dict:
    r = await client.get(f"https://registry.npmjs.org/{p.name}", timeout=15,
                         headers={**_UA, "Accept": "application/vnd.npm.install-v1+json"})
    if r.status_code != 200:
        return {}
    d = r.json()
    latest = (d.get("dist-tags") or {}).get("latest")
    out = {"latest": latest, "released": _date(d.get("modified"))}
    v = p.version or latest
    meta = (d.get("versions") or {}).get(v) or {}
    out["deprecated"] = meta.get("deprecated") if isinstance(meta.get("deprecated"), str) else None
    out["install_script"] = bool(meta.get("hasInstallScript"))
    r = await client.get(f"https://registry.npmjs.org/{p.name}/{v}", headers=_UA, timeout=15)
    if r.status_code == 200:
        m = r.json()
        lic = m.get("license")
        out["license"] = lic if isinstance(lic, str) else (lic or {}).get("type") if isinstance(lic, dict) else None
        scripts = m.get("scripts") or {}
        hooks = [k for k in ("preinstall", "install", "postinstall") if k in scripts]
        if hooks:
            out["install_script"] = True
            out["install_hooks"] = {k: scripts[k][:120] for k in hooks}
    return out


async def _go(client: httpx.AsyncClient, p: Package) -> dict:
    mod = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), p.name)
    r = await client.get(f"https://proxy.golang.org/{mod}/@latest", headers=_UA, timeout=15)
    if r.status_code != 200:
        return {}
    d = r.json()
    return {"latest": d.get("Version"), "released": _date(d.get("Time"))}


async def _crates(client: httpx.AsyncClient, p: Package) -> dict:
    r = await client.get(f"https://crates.io/api/v1/crates/{p.name}", headers=_UA, timeout=15)
    if r.status_code != 200:
        return {}
    d = r.json()
    crate, versions = d.get("crate") or {}, d.get("versions") or []
    mine = next((v for v in versions if v.get("num") == p.version), None) or (versions[0] if versions else {})
    return {
        "latest": crate.get("max_stable_version") or crate.get("max_version"),
        "released": _date(crate.get("updated_at")), "first": _date(crate.get("created_at")),
        "license": mine.get("license"), "yanked": bool(mine.get("yanked")),
    }


_LOOKUP = {"PyPI": _pypi, "npm": _npm, "Go": _go, "crates.io": _crates}


async def _meta(client: httpx.AsyncClient, p: Package) -> dict:
    key = f"reg:{p.ecosystem}:{p.name}:{p.version}"
    hit = store.cache_get(key, TTL)
    if hit is not None:
        return hit
    try:
        meta = await _LOOKUP[p.ecosystem](client, p)
    except (httpx.HTTPError, ValueError):
        meta = {}
    store.cache_put(key, meta)
    return meta


def _findings(p: Package, m: dict) -> list[Finding]:
    out: list[Finding] = []
    ver = f"{p.name} {p.version}" if p.version else p.name
    if m.get("yanked"):
        out.append(Finding("supply", Severity.HIGH, f"{ver} was yanked from the registry",
                           "The maintainers pulled this exact version, usually because it is broken or "
                           "compromised. Fresh installs will fail or silently resolve to something else.",
                           p.source, p.line, package=p.name, version=p.version,
                           fix=f"Upgrade to {m['latest']}" if m.get("latest") else None))
    if m.get("deprecated"):
        out.append(Finding("supply", Severity.MEDIUM, f"{p.name} is deprecated",
                           f"Registry notice: {m['deprecated'][:200]}", p.source, p.line,
                           package=p.name, version=p.version, fix="Move to the replacement the maintainers name"))
    if m.get("install_script"):
        common = p.name in set(popular("npm")[:1500])
        hooks = ", ".join(m.get("install_hooks") or {}) or "install"
        out.append(Finding("supply", Severity.LOW if common else Severity.MEDIUM,
                           f"{p.name} runs a script on npm install",
                           f"Lifecycle hook ({hooks}) executes with your user's rights the moment the package is "
                           "installed, before any of your code runs. This is how most npm malware fires.",
                           p.source, p.line, package=p.name, version=p.version,
                           fix="Read the hook; install with --ignore-scripts if you do not need it",
                           data={"hooks": m.get("install_hooks") or {}}))
    age = _days_since(m.get("first"))
    if age is not None and age < 30:
        out.append(Finding("supply", Severity.MEDIUM, f"{p.name} was first published {age} days ago",
                           "Very new packages have no track record and are the usual vehicle for typosquats "
                           "and dependency-confusion attacks.", p.source, p.line,
                           package=p.name, version=p.version, fix="Confirm the author and source repository"))
    stale = _days_since(m.get("released"))
    if stale is not None and stale > 730 and _behind(p.version, m.get("latest")) == "current":
        out.append(Finding("supply", Severity.LOW, f"{p.name} has had no release since {m['released']}",
                           "Nobody is shipping fixes. Any vulnerability found from here on stays open.",
                           p.source, p.line, package=p.name, version=p.version,
                           fix="Check whether the project is archived and plan a replacement"))
    lic = m.get("license")
    if lic and _COPYLEFT.search(lic):
        out.append(Finding("license", Severity.LOW, f"{p.name} is licensed {lic}",
                           "Copyleft terms can require you to publish your own source when you distribute "
                           "a product that links this package.", p.source, p.line,
                           package=p.name, version=p.version, data={"license": lic}))
    return out


async def check(packages: list[Package], client: httpx.AsyncClient | None = None) -> list[Finding]:
    direct, seen = [], set()
    for p in packages:
        if p.direct and p.ecosystem in _LOOKUP and (p.ecosystem, p.name) not in seen:
            seen.add((p.ecosystem, p.name))
            direct.append(p)
    direct = direct[:MAX_PACKAGES]
    if not direct:
        return []
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    sem = asyncio.Semaphore(8)

    async def one(p: Package):
        async with sem:
            return p, await _meta(client, p)

    try:
        results = await asyncio.gather(*(one(p) for p in direct))
    finally:
        if own:
            await client.aclose()

    findings: list[Finding] = []
    for p, m in results:
        p.latest, p.released, p.license = m.get("latest"), m.get("released"), m.get("license")
        p.behind = _behind(p.version, m.get("latest"))
        findings += _findings(p, m)
    return findings
