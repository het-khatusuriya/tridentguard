from __future__ import annotations

import re

from ..models import Package
from . import parser

_REQ = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*"
    r"(?P<op>===|==|~=|>=|<=|!=|>|<)?\s*(?P<ver>[A-Za-z0-9.*+!_-]+)?"
)


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@parser("requirements*.txt", "constraints*.txt")
def parse_requirements(path: str, text: str):
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http", "file:", ".", "/")):
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        m = _REQ.match(line)
        if not m or not m.group("name"):
            continue
        version = m.group("ver") if m.group("op") in ("==", "===") else None
        yield Package("PyPI", normalize(m.group("name")), version, path, n)


@parser("pyproject.toml")
def parse_pyproject(path: str, text: str):
    try:
        import tomllib
    except ModuleNotFoundError:  # py<3.11
        return
    try:
        data = tomllib.loads(text)
    except Exception:
        return
    deps = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        deps.extend(group)
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        v = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
        deps.append(f"{name}=={v[1:]}" if v and v.startswith("=") else name)
    for d in deps:
        m = _REQ.match(d)
        if not m:
            continue
        version = m.group("ver") if m.group("op") in ("==", "===") else None
        yield Package("PyPI", normalize(m.group("name")), version, path)
