"""Policy as code.

A tridentguard.yml in the scanned repo (or the built-in default) is a list of
rules. Each rule is a small predicate over findings; the first action in
block > warn order that matches decides the verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

import yaml

from .models import Finding, RuleResult, Severity, Verdict

DEFAULT_POLICY = """\
# TridentGuard default policy. Copy to tridentguard.yml in your repo to customise.
version: 1
rules:
  - name: no-malicious-or-critical
    description: Block on packages flagged as malware or with a critical CVE
    when: {kind: vuln, min_severity: critical}
    action: block

  - name: exploited-in-the-wild
    description: Block CVEs on CISA's known-exploited list, whatever their CVSS
    when: {kind: vuln, exploited: true}
    action: block

  - name: no-secrets
    description: Block committed credentials outside test code
    when: {kind: secret, min_severity: high}
    action: block

  - name: no-typosquats
    description: Block likely typosquats until a human confirms the package
    when: {kind: typosquat}
    action: block

  - name: pwn-request
    description: Block pull_request_target workflows that check out fork code
    when: {kind: actions, min_severity: critical}
    action: block

  - name: high-vuln-in-use
    description: Block high severity CVEs in packages that are actually imported
    when: {kind: vuln, min_severity: high, reachable: true}
    action: block

  - name: high-vuln-unused
    description: Warn on high severity CVEs in packages nothing imports
    when: {kind: vuln, min_severity: high}
    action: warn

  - name: pin-actions
    description: Warn on actions not pinned to a commit SHA
    when: {kind: actions, title_contains: "not pinned"}
    action: warn

  - name: dockerfile-hygiene
    description: Warn on medium+ Dockerfile findings
    when: {kind: docker, min_severity: medium}
    action: warn

  - name: package-health
    description: Warn on yanked, deprecated or install-script packages
    when: {kind: supply, min_severity: medium}
    action: warn

ignore: []   # finding ids or package names to skip, e.g. ["GHSA-xxxx", "lodash"]
"""


@dataclass
class Rule:
    name: str
    action: str
    description: str
    when: dict
    _pred: Callable[[Finding], bool] = field(repr=False, default=lambda f: True)

    def matches(self, f: Finding) -> bool:
        return self._pred(f)


def _predicate(when: dict) -> Callable[[Finding], bool]:
    kind = when.get("kind")
    min_sev = Severity(when["min_severity"]).rank if "min_severity" in when else None
    reachable = when.get("reachable")
    contains = (when.get("title_contains") or "").lower()
    package = when.get("package")
    exploited = when.get("exploited")

    def pred(f: Finding) -> bool:
        if exploited is not None and bool(f.data.get("kev")) is not exploited:
            return False
        if kind and f.kind != kind:
            return False
        if min_sev is not None and f.severity.rank < min_sev:
            return False
        if reachable is not None and f.reachable is not reachable:
            return False
        if contains and contains not in f.title.lower():
            return False
        if package and f.package != package:
            return False
        return True
    return pred


@dataclass
class Policy:
    rules: list[Rule]
    ignore: list[str]
    source: str   # "repo" or "default"

    @classmethod
    def load(cls, text: str | None) -> "Policy":
        source = "repo" if text else "default"
        doc = yaml.safe_load(text or DEFAULT_POLICY) or {}
        rules = []
        for raw in doc.get("rules") or []:
            when = raw.get("when") or {}
            action = raw.get("action", "warn")
            if action not in ("block", "warn"):
                raise ValueError(f"rule {raw.get('name')}: action must be block or warn")
            rules.append(Rule(raw.get("name", "unnamed"), action, raw.get("description", ""),
                              when, _predicate(when)))
        return cls(rules, [str(x) for x in doc.get("ignore") or []], source)

    def apply(self, findings: list[Finding]) -> tuple[Verdict, list[RuleResult], list[Finding]]:
        ignored = [f for f in findings if self._ignored(f)]
        live = [f for f in findings if not self._ignored(f)]
        results = []
        for r in self.rules:
            hit = [f for f in live if r.matches(f)]
            if hit:
                results.append(RuleResult(r.name, r.action, hit, r.description))
        if any(r.action == "block" for r in results):
            verdict = Verdict.BLOCK
        elif results:
            verdict = Verdict.WARN
        else:
            verdict = Verdict.PASS
        return verdict, results, ignored

    def _ignored(self, f: Finding) -> bool:
        if not self.ignore:
            return False
        return bool({f.package, *f.ids} & set(self.ignore))
