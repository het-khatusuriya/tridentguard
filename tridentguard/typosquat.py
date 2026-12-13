from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from .models import Finding, Package, Severity

_DATA = Path(__file__).resolve().parent.parent / "data"

_SUFFIXES = ("-dev", "-py", "-python", "-js", "-node", "2", "3", "-utils", "-lib")


@lru_cache(maxsize=None)
def popular(ecosystem: str) -> list[str]:
    fn = {"PyPI": "top_pypi.txt", "npm": "top_npm.txt"}.get(ecosystem)
    if not fn or not (_DATA / fn).exists():
        return []
    return [l.strip() for l in (_DATA / fn).read_text().splitlines() if l.strip()]


def _dl(a: str, b: str, limit: int = 2) -> int:
    """Damerau-Levenshtein distance, bailing out early past `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            d = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                d = min(d, prev2[j - 2] + 1)
            cur.append(d)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _bare(name: str) -> str:
    n = name.lower()
    for s in _SUFFIXES:
        if n.endswith(s) and len(n) > len(s) + 2:
            n = n[: -len(s)]
    return n.replace("_", "-").replace(".", "-")


def check(packages: list[Package]) -> list[Finding]:
    out: list[Finding] = []
    for p in packages:
        top = popular(p.ecosystem)
        if not top:
            continue
        name = p.name.lower()
        known = set(top)
        if name in known:
            continue
        base = _bare(name)
        rank = {n: i for i, n in enumerate(top[:1500])}
        best = None
        for cand, r in rank.items():
            if cand == name:
                continue
            if _bare(cand) == base and cand != name:
                best = (cand, 0, r)
                break
            if abs(len(cand) - len(name)) <= 1 and _dl(name, cand, 1) <= 1:
                if best is None or r < best[2]:
                    best = (cand, 1, r)
        if best is None:
            continue
        cand, dist, r = best
        reason = ("differs only by a common suffix" if dist == 0
                  else "is one edit away") + f" from the popular package '{cand}' (rank {r + 1})"
        out.append(Finding(
            "typosquat", Severity.HIGH, f"Possible typosquat: {p.name}",
            f"'{p.name}' {reason} and is not itself a well-known package. Confirm the author "
            "and repository before installing; typosquats are a standard way to ship malware.",
            p.source, p.line, package=p.name, version=p.version,
            fix=f"Did you mean {cand}?", data={"candidate": cand, "distance": dist},
        ))
    return out
