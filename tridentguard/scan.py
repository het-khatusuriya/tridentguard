from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import asdict

import httpx

from . import exploit, osv, reach, registry, secrets, typosquat
from .fetch import Snapshot, snapshot
from .lint import lint_all
from .manifests import parse_all
from .models import Report, Verdict
from .policy import Policy


async def scan_snapshot(snap: Snapshot, policy_text: str | None = None,
                        client: httpx.AsyncClient | None = None) -> Report:
    t: dict[str, float] = {}
    t0 = time.perf_counter()

    packages = parse_all(snap.manifests)
    t["parse"] = time.perf_counter() - t0

    t1 = time.perf_counter()
    findings, supply = await asyncio.gather(osv.check(packages, client), registry.check(packages, client))
    t["osv"] = time.perf_counter() - t1

    t2 = time.perf_counter()
    await exploit.annotate(findings, client)
    t["exploit"] = time.perf_counter() - t2

    t3 = time.perf_counter()
    reach.annotate(findings, snap.code)
    findings += supply
    findings += typosquat.check(packages)
    findings += secrets.scan({**snap.manifests, **snap.code})
    findings += lint_all(snap.manifests)
    t["lint"] = time.perf_counter() - t3

    policy_text = policy_text if policy_text is not None else snap.manifests.get("tridentguard.yml")
    policy = Policy.load(policy_text)
    verdict, rules, ignored = policy.apply(findings)
    findings.sort(key=lambda f: (-f.severity.rank, f.kind, f.file, f.line))
    t["total"] = time.perf_counter() - t0

    report = Report(snap.full_name, snap.ref, snap.commit, packages, findings, rules, verdict, t,
                    files_seen=snap.files_seen)
    report.scan_info = {"policy_source": policy.source, "ignored": len(ignored),
                        "manifests": sorted(m for m in snap.manifests if not m.startswith(".github/")),
                        "workflows": sum(1 for m in snap.manifests if m.startswith(".github/workflows/")),
                        "pinned": sum(1 for p in packages if p.version),
                        "direct": sum(1 for p in packages if p.direct),
                        "exploited": sum(1 for f in findings if f.data.get("kev")),
                        "ecosystems": sorted({p.ecosystem for p in packages})}
    return report


async def scan_url(url: str, policy_text: str | None = None) -> Report:
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
        t0 = time.perf_counter()
        snap = await snapshot(url, client)
        fetch_time = time.perf_counter() - t0
        report = await scan_snapshot(snap, policy_text, client)
    report.timings["fetch"] = fetch_time
    report.timings["total"] += fetch_time
    return report


def to_dict(report: Report) -> dict:
    d = asdict(report)
    d["verdict"] = report.verdict.value
    d["score"] = report.score()
    d["counts"] = report.by_severity()
    d["id"] = uuid.uuid4().hex[:12]
    d["scan"] = d.pop("scan_info") or {}
    for f in d["findings"]:
        f["severity"] = f["severity"].value if hasattr(f["severity"], "value") else f["severity"]
    for r in d["rules"]:
        for f in r["matched"]:
            f["severity"] = f["severity"].value if hasattr(f["severity"], "value") else f["severity"]
    return d
