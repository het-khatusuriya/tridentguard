from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Verdict(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


@dataclass
class Package:
    ecosystem: str          # PyPI | npm | Go
    name: str
    version: Optional[str]  # None when the manifest doesn't pin
    source: str             # file it came from
    line: int = 0
    dev: bool = False
    direct: bool = True
    latest: Optional[str] = None
    released: Optional[str] = None   # date of the latest release, YYYY-MM-DD
    license: Optional[str] = None
    behind: Optional[str] = None     # "2 major", "minor", "patch", "current"


@dataclass
class Finding:
    kind: str               # vuln | typosquat | supply | license | secret | docker | actions
    severity: Severity
    title: str
    detail: str
    file: str
    line: int = 0
    package: Optional[str] = None
    version: Optional[str] = None
    ids: list[str] = field(default_factory=list)
    fix: Optional[str] = None          # human-readable one-liner
    fixable: bool = False              # a FixAction exists for it
    reachable: Optional[bool] = None   # vuln packages only
    data: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.file}:{self.line}:{self.title}"


@dataclass
class RuleResult:
    rule: str
    action: str             # block | warn
    matched: list[Finding]
    description: str


@dataclass
class Report:
    repo: str
    ref: str
    commit: str
    packages: list[Package]
    findings: list[Finding]
    rules: list[RuleResult]
    verdict: Verdict
    timings: dict[str, float]
    files_seen: int = 0
    scan_info: Optional[dict] = None

    def by_severity(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def score(self) -> int:
        weights = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
        loss = sum(weights[f.severity.value] for f in self.findings)
        loss += 15 * sum(1 for f in self.findings if f.data.get("kev"))
        return max(0, 100 - loss)
