"""Credentials committed to the repository. Only patterns with a fixed prefix
are reported at high severity; the generic assignment check needs the value
to look random, which keeps placeholders and test fixtures out."""
from __future__ import annotations

import math
import re

from .models import Finding, Severity

_SPECIFIC = [
    ("AWS access key", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{80,})")),
    ("Slack token", re.compile(r"\bxox[abpr]-[0-9A-Za-z-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}")),
    ("OpenAI API key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{40,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Database URL with password", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]+:(?P<v>[^\s@'\"]{6,})@")),
]
_GENERIC = re.compile(
    r"(?i)\b(?P<k>password|passwd|secret(?:_key)?|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b"
    r"\s*[:=]\s*['\"](?P<v>[^'\"\s]{12,})['\"]")
_PLACEHOLDER = re.compile(r"(?i)example|changeme|your[_-]?|placeholder|dummy|xxx|<|\$\{|\{\{|%s|todo|secret$|password$")
_SKIP = (".lock", "-lock.json", ".min.js", ".map", ".md", ".txt", ".svg")
_SKIP_DIRS = ("test", "spec", "fixture", "example", "mock", "docs/")


def _entropy(s: str) -> float:
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _mask(v: str) -> str:
    return v[:4] + "..." + v[-2:] if len(v) > 8 else "..."


def _in_tests(path: str) -> bool:
    low = path.lower()
    return any(part in low for part in _SKIP_DIRS)


def scan(files: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for path, text in files.items():
        if path.endswith(_SKIP):
            continue
        tests = _in_tests(path)
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 400:
                continue
            for label, pat in _SPECIFIC:
                m = pat.search(line)
                if not m:
                    continue
                raw = m.groupdict().get("v") or m.group(0)
                shown = "Key block starts" if label == "Private key" else f"`{_mask(raw)}`"
                out.append(Finding(
                    "secret", Severity.LOW if tests else Severity.HIGH, f"{label} in {path.rsplit('/', 1)[-1]}",
                    f"{shown} on line {n}. Anything committed is in the history for good, even after "
                    "a revert; the only fix is to revoke it.",
                    path, n, fix="Revoke the credential, then load it from the environment or a secrets manager",
                    data={"label": label, "test_file": tests}))
                break
            else:
                m = _GENERIC.search(line)
                if m and not _PLACEHOLDER.search(m.group("v")) and _entropy(m.group("v")) >= 3.5 and not tests:
                    out.append(Finding(
                        "secret", Severity.MEDIUM, f"Hard-coded {m.group('k').lower()} in {path.rsplit('/', 1)[-1]}",
                        f"`{m.group('k')} = {_mask(m.group('v'))}` on line {n} looks like a real value, not a placeholder.",
                        path, n, fix="Move it to an environment variable and rotate it",
                        data={"label": "generic", "test_file": False}))
    return out
