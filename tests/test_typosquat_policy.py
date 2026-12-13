import pytest

from tridentguard import typosquat
from tridentguard.models import Finding, Package, Severity, Verdict
from tridentguard.policy import DEFAULT_POLICY, Policy


def test_typosquat_edit_distance_and_suffix():
    pkgs = [Package("PyPI", "requets", "1.0", "requirements.txt", 1),
            Package("PyPI", "requests", "2.31.0", "requirements.txt", 2),
            Package("npm", "express-utils", None, "package.json"),
            Package("npm", "react", None, "package.json")]
    out = typosquat.check(pkgs)
    assert {f.package: f.data["candidate"] for f in out} == {"requets": "requests", "express-utils": "express"}


def test_transposition_counts_as_one_edit():
    assert typosquat._dl("lodahs", "lodash", 1) == 1
    assert typosquat._dl("lodash", "lodash", 1) == 0
    assert typosquat._dl("abc", "xyz", 1) > 1


def _f(kind, sev, reachable=None, title="x", package=None, ids=()):
    return Finding(kind, sev, title, "", "f", package=package, reachable=reachable, ids=list(ids))


def test_default_policy_verdicts():
    p = Policy.load(None)
    assert p.source == "default"
    assert p.apply([])[0] == Verdict.PASS
    assert p.apply([_f("vuln", Severity.HIGH, reachable=False)])[0] == Verdict.WARN
    assert p.apply([_f("vuln", Severity.HIGH, reachable=True)])[0] == Verdict.BLOCK
    assert p.apply([_f("typosquat", Severity.HIGH)])[0] == Verdict.BLOCK
    assert p.apply([_f("docker", Severity.LOW)])[0] == Verdict.PASS


def test_repo_policy_and_ignore():
    text = """rules:
  - name: strict-docker
    when: {kind: docker, min_severity: low}
    action: block
ignore: [GHSA-1234, lodash]
"""
    p = Policy.load(text)
    assert p.source == "repo"
    verdict, rules, ignored = p.apply([
        _f("docker", Severity.LOW),
        _f("vuln", Severity.CRITICAL, package="lodash"),
        _f("vuln", Severity.CRITICAL, ids=["GHSA-1234"]),
    ])
    assert verdict == Verdict.BLOCK
    assert [r.rule for r in rules] == ["strict-docker"]
    assert len(ignored) == 2


def test_bad_action_rejected():
    with pytest.raises(ValueError):
        Policy.load("rules:\n  - name: x\n    when: {}\n    action: explode\n")


def test_default_policy_text_parses():
    assert len(Policy.load(DEFAULT_POLICY).rules) >= 5
