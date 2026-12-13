"""Deterministic fixes.

Each FixAction knows how to rewrite one file for one finding. No model is
involved here: the change is the same every time and easy to review. A set of
actions becomes a unified diff for the UI, or a branch + pull request.
"""
from __future__ import annotations

import base64
import difflib
import json
import os
import re
from dataclasses import dataclass, field

import httpx

from .models import Finding, Report


@dataclass
class FixAction:
    finding: Finding
    file: str
    describe: str

    def apply(self, text: str) -> str:
        raise NotImplementedError


class PinVersion(FixAction):
    def apply(self, text: str) -> str:
        f = self.finding
        new = f.data["fixed"]
        if self.file.endswith(".json"):
            pat = re.compile(rf'("{re.escape(f.package)}"\s*:\s*")[^"]*(")')
            return pat.sub(rf"\g<1>{new}\2", text, count=1)
        pat = re.compile(rf"^(\s*{re.escape(f.package)}\s*(\[[^\]]*\])?\s*==\s*){re.escape(f.version)}",
                         re.M | re.I)
        return pat.sub(rf"\g<1>{new}", text, count=1)


class PinActionSHA(FixAction):
    sha: str = ""

    def apply(self, text: str) -> str:
        uses = self.finding.data["uses"]
        ref = self.finding.data.get("ref", "")
        repo = uses.split("@")[0]
        return text.replace(f"uses: {uses}", f"uses: {repo}@{self.sha} # {ref}")


class AddPermissions(FixAction):
    def apply(self, text: str) -> str:
        if re.search(r"^permissions:", text, re.M):
            return text
        return re.sub(r"^jobs:", "permissions:\n  contents: read\n\njobs:", text, count=1, flags=re.M)


class NonRootUser(FixAction):
    def apply(self, text: str) -> str:
        if re.search(r"^\s*USER\s+", text, re.M):
            return text
        lines = text.splitlines(keepends=True)
        for i in range(len(lines) - 1, -1, -1):
            if re.match(r"\s*(CMD|ENTRYPOINT)\b", lines[i]):
                lines.insert(i, "RUN useradd --system --create-home app && chown -R app /app\nUSER app\n")
                return "".join(lines)
        return text.rstrip("\n") + "\nRUN useradd --system --create-home app\nUSER app\n"


@dataclass
class FixPlan:
    actions: list[FixAction] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def rewrite(self, files: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for a in self.actions:
            src = out.get(a.file, files.get(a.file))
            if src is None:
                continue
            new = a.apply(src)
            if new != src:
                out[a.file] = new
        return out

    def diff(self, files: dict[str, str]) -> str:
        chunks = []
        for path, new in self.rewrite(files).items():
            chunks.append("".join(difflib.unified_diff(
                files[path].splitlines(keepends=True), new.splitlines(keepends=True),
                f"a/{path}", f"b/{path}")))
        return "\n".join(chunks)


_API = "https://api.github.com"


def _gh_headers(token: str | None = None) -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "tridentguard"}
    tok = token or os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


async def _resolve_sha(client: httpx.AsyncClient, repo: str, ref: str) -> str | None:
    r = await client.get(f"{_API}/repos/{repo}/commits/{ref}", headers=_gh_headers())
    if r.status_code != 200:
        return None
    return r.json().get("sha")


async def plan(report: Report, client: httpx.AsyncClient | None = None) -> FixPlan:
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    p = FixPlan()
    seen_perm = set()
    try:
        for f in report.findings:
            if not f.fixable:
                continue
            if f.kind == "vuln" and f.data.get("fixed"):
                p.actions.append(PinVersion(f, f.file, f"{f.package}: {f.version} -> {f.data['fixed']}"))
            elif f.kind == "actions" and "uses" in f.data:
                uses = f.data["uses"]
                repo, _, ref = uses.partition("@")
                sha = await _resolve_sha(client, "/".join(repo.split("/")[:2]), ref or "HEAD")
                if sha:
                    a = PinActionSHA(f, f.file, f"pin {uses} to {sha[:12]}")
                    a.sha = sha
                    p.actions.append(a)
                else:
                    p.skipped.append(f"{uses}: could not resolve the ref on GitHub")
            elif f.kind == "actions" and "permissions" in f.title and f.file not in seen_perm:
                seen_perm.add(f.file)
                p.actions.append(AddPermissions(f, f.file, "add read-only permissions block"))
            elif f.kind == "docker" and "root" in f.title:
                p.actions.append(NonRootUser(f, f.file, "run as a non-root user"))
    finally:
        if own:
            await client.aclose()
    return p


def pr_body(report: Report, fix: FixPlan, summary: dict | None) -> str:
    lines = [f"TridentGuard scanned `{report.repo}` at `{report.commit[:10]}` and returned **{report.verdict.value}**.", ""]
    if summary:
        lines += [summary.get("headline", ""), "", summary.get("risk", ""), ""]
    lines += ["### Changes", ""] + [f"- {a.describe} (`{a.file}`)" for a in fix.actions]
    if fix.skipped:
        lines += ["", "### Not changed automatically", ""] + [f"- {s}" for s in fix.skipped]
    manual = [f for f in report.findings if not f.fixable and f.severity.rank >= 2]
    if manual:
        lines += ["", "### Still needs a human", ""] + [f"- {f.title} (`{f.file}`)" for f in manual[:12]]
    return "\n".join(lines)


async def open_pr(repo: str, base: str, files: dict[str, str], changed: dict[str, str],
                  title: str, body: str, token: str | None = None) -> str:
    """Create a branch with the rewritten files and open a PR. Returns the PR URL."""
    h = _gh_headers(token)
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.get(f"{_API}/repos/{repo}/git/ref/heads/{base}", headers=h)
        r.raise_for_status()
        base_sha = r.json()["object"]["sha"]
        branch = f"tridentguard/fixes-{base_sha[:7]}"
        r = await c.post(f"{_API}/repos/{repo}/git/refs", headers=h,
                         json={"ref": f"refs/heads/{branch}", "sha": base_sha})
        if r.status_code == 422:
            # branch exists from an earlier run; look for its PR
            prs = await c.get(f"{_API}/repos/{repo}/pulls", headers=h,
                              params={"head": f"{repo.split('/')[0]}:{branch}", "state": "open"})
            if prs.status_code == 200 and prs.json():
                return prs.json()[0]["html_url"]
        else:
            r.raise_for_status()
        for path, content in changed.items():
            meta = await c.get(f"{_API}/repos/{repo}/contents/{path}", headers=h, params={"ref": branch})
            sha = meta.json().get("sha") if meta.status_code == 200 else None
            payload = {"message": f"tridentguard: update {path}", "branch": branch,
                       "content": base64.b64encode(content.encode()).decode()}
            if sha:
                payload["sha"] = sha
            r = await c.put(f"{_API}/repos/{repo}/contents/{path}", headers=h, json=payload)
            r.raise_for_status()
        r = await c.post(f"{_API}/repos/{repo}/pulls", headers=h,
                         json={"title": title, "head": branch, "base": base, "body": body})
        r.raise_for_status()
        return r.json()["html_url"]
