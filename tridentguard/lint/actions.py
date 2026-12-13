from __future__ import annotations

import re

import yaml

from ..models import Finding, Severity

_SHA = re.compile(r"^[0-9a-f]{40}$")
_RISKY_EVENTS = ("pull_request_target", "issue_comment", "workflow_run")
_INJECTABLE = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit)\."
    r"(title|body|head\.ref|ref|message|label\.name)\s*\}\}"
)


def _uses_lines(text: str) -> dict[str, int]:
    """Map a `uses:` value to the line it first appears on (yaml loses line numbers)."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"\s*-?\s*uses:\s*['\"]?([^'\"#\s]+)", line)
        if m:
            out.setdefault(m.group(1), n)
    return out


def lint(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return [Finding("actions", Severity.LOW, "Workflow is not valid YAML",
                        "The file could not be parsed, so it was not checked.", path)]
    if not isinstance(doc, dict):
        return out

    lines = _uses_lines(text)
    # PyYAML turns the `on:` key into boolean True
    on = doc.get("on", doc.get(True, {}))
    events = list(on.keys()) if isinstance(on, dict) else ([on] if isinstance(on, str) else on or [])

    for ev in events:
        if ev in _RISKY_EVENTS:
            out.append(Finding(
                "actions", Severity.HIGH, f"Workflow triggers on {ev}",
                f"`{ev}` runs with write permissions and secrets available, even for code from "
                "forks. Combined with a checkout of the PR head this is remote code execution "
                "on your repo.", path, 0,
                fix="Use pull_request, or split privileged work into a separate workflow",
            ))

    jobs = doc.get("jobs") or {}
    top_perms = doc.get("permissions")

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if top_perms is None and job.get("permissions") is None:
            out.append(Finding(
                "actions", Severity.MEDIUM, f"Job '{job_name}' has no permissions block",
                "Without an explicit permissions block the GITHUB_TOKEN gets the repository "
                "default, which is often read/write on everything.",
                path, 0, fix="permissions:\n  contents: read", fixable=True,
                data={"job": job_name},
            ))
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if uses and not uses.startswith(("./", "docker://")):
                ref = uses.split("@", 1)[1] if "@" in uses else ""
                if not _SHA.match(ref):
                    sev = Severity.HIGH if not ref or ref in ("main", "master") else Severity.MEDIUM
                    out.append(Finding(
                        "actions", sev, f"Action not pinned to a commit: {uses}",
                        "A tag or branch can be moved by the action's maintainer, or by anyone "
                        "who takes over the account. The tj-actions/changed-files incident in "
                        "2025 rewrote a tag to leak CI secrets. Pin to a full commit SHA.",
                        path, lines.get(uses, 0), fix=f"{uses.split('@')[0]}@<40-char-sha> # {ref}",
                        fixable=True, data={"uses": uses, "ref": ref},
                    ))
            run = step.get("run")
            if isinstance(run, str) and _INJECTABLE.search(run):
                out.append(Finding(
                    "actions", Severity.HIGH, "Untrusted input interpolated into a run script",
                    "Issue titles, PR bodies and branch names are attacker controlled. Expanding "
                    "them inside `run:` lets anyone inject shell commands. Pass them through an "
                    "env var instead.", path, 0,
                    fix="env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo \"$TITLE\"",
                ))
            with_ = step.get("with") or {}
            if isinstance(uses, str) and uses.startswith("actions/checkout") and \
                    "pull_request_target" in events and \
                    str(with_.get("ref", "")).startswith("${{ github.event.pull_request"):
                out.append(Finding(
                    "actions", Severity.CRITICAL,
                    "pull_request_target checks out the PR head",
                    "This is the classic 'pwn request': fork code runs with your secrets.",
                    path, 0,
                ))
    return out
