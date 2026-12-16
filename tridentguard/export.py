"""Interchange formats: CycloneDX for inventory tooling, SARIF for GitHub code scanning."""
from __future__ import annotations

from datetime import datetime, timezone

from . import __version__

_PURL = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo"}
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _purl(p: dict) -> str:
    kind = _PURL.get(p["ecosystem"], p["ecosystem"].lower())
    name = p["name"]
    if kind == "npm" and name.startswith("@"):
        name = name.replace("@", "%40", 1)
    return f"pkg:{kind}/{name}" + (f"@{p['version']}" if p.get("version") else "")


def sbom(r: dict) -> dict:
    seen, comps = set(), []
    for p in r["packages"]:
        purl = _purl(p)
        if purl in seen:
            continue
        seen.add(purl)
        c = {"type": "library", "bom-ref": purl, "name": p["name"], "purl": purl,
             "scope": "optional" if p.get("dev") else "required"}
        if p.get("version"):
            c["version"] = p["version"]
        if p.get("license"):
            c["licenses"] = [{"license": {"name": p["license"]}}]
        comps.append(c)
    by_name = {(p["ecosystem"], p["name"], p.get("version")): _purl(p) for p in r["packages"]}
    vulns = []
    for f in r["findings"]:
        if f["kind"] != "vuln" or not f.get("ids"):
            continue
        ref = by_name.get((f["data"].get("ecosystem"), f["package"], f["version"]))
        for vid in f["ids"]:
            vulns.append({
                "id": vid, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"},
                "ratings": [{"severity": f["severity"], "method": "other"}],
                "affects": [{"ref": ref}] if ref else [],
                "recommendation": f.get("fix"),
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"name": "tridentguard", "version": __version__}],
            "component": {"type": "application", "name": r["repo"], "version": r["commit"][:12]},
        },
        "components": comps, "vulnerabilities": vulns,
    }


def sarif(r: dict) -> dict:
    rules, results = {}, []
    for f in r["findings"]:
        rid = f"tridentguard/{f['kind']}"
        rules.setdefault(rid, {"id": rid, "name": f["kind"].capitalize(),
                               "shortDescription": {"text": f"{f['kind']} finding"},
                               "helpUri": "https://github.com/het-khatusuriya/tridentguard"})
        text = f["title"]
        if f.get("fix"):
            text += f". Fix: {f['fix']}"
        res = {
            "ruleId": rid, "level": _LEVEL.get(f["severity"], "warning"),
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": max(1, f.get("line") or 1)}}}],
            "properties": {"severity": f["severity"], "ids": f.get("ids") or [],
                           "reachable": f.get("reachable"), "exploited": bool(f["data"].get("kev"))},
        }
        if f.get("package"):
            res["partialFingerprints"] = {"package": f"{f['package']}@{f.get('version')}"}
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "TridentGuard", "version": __version__,
                                      "informationUri": "https://github.com/het-khatusuriya/tridentguard",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }
