import json
import os

import httpx
import pytest
import respx

from tridentguard import fixes
from tridentguard.fetch import Snapshot, local_snapshot, parse_url, RepoError
from tridentguard.scan import scan_snapshot, to_dict

HERE = os.path.dirname(__file__)
DEMO = os.path.join(HERE, "fixtures", "demo")


def test_parse_url_forms():
    assert parse_url("psf/requests") == ("psf", "requests", None)
    assert parse_url("https://github.com/psf/requests.git") == ("psf", "requests", None)
    assert parse_url("https://github.com/psf/requests/tree/main") == ("psf", "requests", "main")
    with pytest.raises(RepoError):
        parse_url("https://gitlab.com/a/b")
    with pytest.raises(RepoError):
        parse_url("http://169.254.169.254/latest")


def _osv_response(request):
    body = json.loads(request.content)
    name = body["package"]["name"]
    if name == "pyyaml":
        return httpx.Response(200, json={"vulns": [{
            "id": "GHSA-8q59-q68h-6hv4", "summary": "Improper Input Validation in PyYAML",
            "aliases": ["CVE-2020-14343"],
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"name": "pyyaml", "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.1"}, {"fixed": "5.4"}]}]}],
        }]})
    if name == "lodash":
        return httpx.Response(200, json={"vulns": [{
            "id": "GHSA-1", "summary": "Prototype pollution", "aliases": ["CVE-2020-1"],
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}],
        }, {
            "id": "GHSA-2", "summary": "ReDoS", "aliases": ["CVE-2020-2"],
            "database_specific": {"severity": "MODERATE"},
            "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
        }]})
    return httpx.Response(200, json={})


@respx.mock
async def test_scan_demo_fixture():
    respx.post("https://api.osv.dev/v1/query").mock(side_effect=_osv_response)
    snap = local_snapshot(DEMO)
    report = await scan_snapshot(snap)

    assert report.verdict.value == "BLOCK"
    vulns = {f.package: f for f in report.findings if f.kind == "vuln"}
    assert vulns["pyyaml"].reachable is True
    assert vulns["pyyaml"].fix == "Upgrade to 5.4"
    assert vulns["lodash"].reachable is False
    assert vulns["lodash"].data["fixed"] == "4.17.21"      # highest fix across both advisories
    assert vulns["lodash"].severity.value == "high"
    assert any(f.kind == "typosquat" and f.package == "reqeusts" for f in report.findings)
    assert any("pull_request_target" in f.title for f in report.findings)
    assert {r.rule for r in report.rules} >= {"no-malicious-or-critical", "no-typosquats", "high-vuln-unused"}

    d = to_dict(report)
    assert d["verdict"] == "BLOCK" and d["score"] < 50 and d["scan"]["policy_source"] == "default"
    json.dumps(d)


@respx.mock
async def test_fix_plan_and_diff():
    respx.post("https://api.osv.dev/v1/query").mock(side_effect=_osv_response)
    respx.get(url__regex=r"https://api.github.com/repos/.+/commits/.+").mock(
        return_value=httpx.Response(200, json={"sha": "c" * 40}))
    snap = local_snapshot(DEMO)
    report = await scan_snapshot(snap)
    plan = await fixes.plan(report)
    changed = plan.rewrite(snap.manifests)

    assert "pyyaml==5.4" in changed["requirements.txt"]
    assert "reqeusts==2.31.0" in changed["requirements.txt"]          # typosquat is never auto-changed
    assert '"lodash": "4.17.21"' in changed["package.json"]
    wf = changed[".github/workflows/ci.yml"]
    assert "actions/checkout@" + "c" * 40 + " # v4" in wf
    assert "permissions:\n  contents: read" in wf
    assert "USER app" in changed["Dockerfile"]
    diff = plan.diff(snap.manifests)
    assert diff.count("+++ b/") == 4


@respx.mock
async def test_osv_outage_degrades_to_info():
    respx.post("https://api.osv.dev/v1/query").mock(return_value=httpx.Response(503))
    snap = Snapshot("o", "r", "main", "abc", {"requirements.txt": "django==3.2.0\n"}, {}, 1)
    report = await scan_snapshot(snap)
    assert [f.severity.value for f in report.findings] == ["info"]
    assert report.verdict.value == "PASS"
