from __future__ import annotations

import io
import os
import re
import tarfile
from dataclasses import dataclass

import httpx

MAX_ARCHIVE = 40 * 1024 * 1024   # bytes we are willing to download
MAX_FILE = 512 * 1024            # bytes per file we keep in memory
MAX_FILES = 4000

_INTERESTING = (
    "requirements", "constraints", "pyproject.toml", "poetry.lock", "pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "go.mod", "cargo.toml", "cargo.lock", "dockerfile", "tridentguard.yml",
)
_CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs",
             ".rb", ".php", ".java", ".kt", ".cs", ".sh", ".env", ".yml", ".yaml", ".toml",
             ".ini", ".cfg", ".properties", ".json")
_SKIP_DIRS = ("node_modules/", "vendor/", ".venv/", "venv/", "site-packages/", "dist/", "build/", ".git/",
              "fixtures/", "testdata/", "__fixtures__/")

_URL = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(?:\.git)?(?:/(?:tree|commit)/(?P<ref>[\w./-]+))?/?$")


class RepoError(Exception):
    pass


@dataclass
class Snapshot:
    owner: str
    repo: str
    ref: str
    commit: str
    manifests: dict[str, str]   # path -> text
    code: dict[str, str]        # path -> text, for reachability
    files_seen: int

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"


def parse_url(url: str) -> tuple[str, str, str | None]:
    url = url.strip()
    if "/" in url and "github.com" not in url and url.count("/") == 1:
        url = "https://github.com/" + url
    m = _URL.match(url)
    if not m:
        raise RepoError("Only public GitHub repositories are supported (owner/repo or a github.com URL).")
    return m.group("owner"), m.group("repo"), m.group("ref")


def _headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "tridentguard"}
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def _wanted(path: str) -> str | None:
    if any(s in path for s in _SKIP_DIRS):
        return None
    name = path.rsplit("/", 1)[-1].lower()
    if name.startswith(_INTERESTING) or name.endswith(".dockerfile") or path.startswith(".github/workflows/"):
        return "manifest"
    if name.endswith(_CODE_EXT) or name.startswith(".env"):
        return "code"
    return None


async def snapshot(url: str, client: httpx.AsyncClient | None = None) -> Snapshot:
    owner, repo, ref = parse_url(url)
    own = client is None
    client = client or httpx.AsyncClient(timeout=30, follow_redirects=True)
    try:
        r = await client.get(f"https://api.github.com/repos/{owner}/{repo}", headers=_headers())
        if r.status_code == 404:
            raise RepoError(f"{owner}/{repo} not found or not public.")
        if r.status_code == 403 and "rate limit" in r.text.lower():
            raise RepoError("GitHub API rate limit hit. Set GITHUB_TOKEN to raise it.")
        r.raise_for_status()
        meta = r.json()
        ref = ref or meta.get("default_branch") or "main"
        if meta.get("size", 0) > 200_000:  # KB
            raise RepoError("Repository is larger than 200 MB; too big for an online scan.")

        c = await client.get(f"https://api.github.com/repos/{owner}/{repo}/commits/{ref}", headers=_headers())
        commit = c.json().get("sha", ref)[:40] if c.status_code == 200 else ref

        async with client.stream("GET", f"https://api.github.com/repos/{owner}/{repo}/tarball/{ref}",
                                 headers=_headers()) as resp:
            resp.raise_for_status()
            buf = io.BytesIO()
            async for chunk in resp.aiter_bytes():
                buf.write(chunk)
                if buf.tell() > MAX_ARCHIVE:
                    raise RepoError("Archive exceeds 40 MB download cap.")
    finally:
        if own:
            await client.aclose()

    buf.seek(0)
    manifests: dict[str, str] = {}
    code: dict[str, str] = {}
    seen = 0
    with tarfile.open(fileobj=buf, mode="r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            seen += 1
            if seen > MAX_FILES:
                break
            path = member.name.split("/", 1)[1] if "/" in member.name else member.name
            kind = _wanted(path)
            if kind is None or member.size > MAX_FILE:
                continue
            fh = tar.extractfile(member)
            if fh is None:
                continue
            try:
                text = fh.read().decode("utf-8", errors="replace")
            except Exception:
                continue
            (manifests if kind == "manifest" else code)[path] = text
    return Snapshot(owner, repo, ref, commit, manifests, code, seen)


def local_snapshot(root: str) -> Snapshot:
    """Same shape as a GitHub snapshot, read from a directory. Used by the CLI and CI."""
    import pathlib
    import subprocess

    base = pathlib.Path(root).resolve()
    manifests: dict[str, str] = {}
    code: dict[str, str] = {}
    seen = 0
    for p in base.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(base).as_posix()
        seen += 1
        kind = _wanted(rel)
        if kind is None or p.stat().st_size > MAX_FILE:
            continue
        try:
            text = p.read_text("utf-8", errors="replace")
        except OSError:
            continue
        (manifests if kind == "manifest" else code)[rel] = text
    try:
        commit = subprocess.run(["git", "-C", str(base), "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=5).stdout.strip() or "local"
    except Exception:
        commit = "local"
    return Snapshot("local", base.name, "working-tree", commit, manifests, code, seen)
