"""Lockfiles. These give exact versions for the whole tree, including
transitive packages, which is where most real exposure hides."""
from __future__ import annotations

import json
import re

from ..models import Package
from . import parser
from ._toml import loads as toml_loads
from .pip import normalize


@parser("poetry.lock")
def parse_poetry_lock(path: str, text: str):
    data = toml_loads(text)
    for pkg in data.get("package") or []:
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        groups = pkg.get("groups") or ([pkg["category"]] if pkg.get("category") else [])
        dev = bool(groups) and "main" not in groups
        yield Package("PyPI", normalize(name), version, path, dev=dev, direct=False)


@parser("Pipfile.lock")
def parse_pipfile_lock(path: str, text: str):
    data = json.loads(text)
    for section, dev in (("default", False), ("develop", True)):
        for name, meta in (data.get(section) or {}).items():
            spec = meta.get("version", "") if isinstance(meta, dict) else ""
            if spec.startswith("=="):
                yield Package("PyPI", normalize(name), spec[2:], path, dev=dev, direct=False)


_YARN_KEY = re.compile(r'^"?(?P<name>@?[^@"\s,]+)@')
_YARN_VER = re.compile(r'^\s+version:?\s+"?(?P<ver>[^"\s]+)"?')


@parser("yarn.lock")
def parse_yarn_lock(path: str, text: str):
    name = None
    seen = set()
    for line in text.splitlines():
        if not line.startswith((" ", "\t", "#")) and line.rstrip().endswith(":"):
            m = _YARN_KEY.match(line)
            name = m.group("name") if m else None
            if name and name.startswith("npm:") is False and "@npm:" in line:
                name = line.split("@npm:")[0].strip('"')
            continue
        if name:
            m = _YARN_VER.match(line)
            if m:
                key = (name, m.group("ver"))
                if key not in seen:
                    seen.add(key)
                    yield Package("npm", name, m.group("ver"), path, direct=False)
                name = None


_PNPM_KEY = re.compile(r"^  '?/?(?P<name>@?[^@'\s(]+)@(?P<ver>[^('\s:]+)")


@parser("pnpm-lock.yaml")
def parse_pnpm_lock(path: str, text: str):
    in_packages = False
    seen = set()
    for line in text.splitlines():
        if not line.startswith(" "):
            in_packages = line.startswith(("packages:", "snapshots:"))
            continue
        if not in_packages:
            continue
        m = _PNPM_KEY.match(line)
        if m and (m.group("name"), m.group("ver")) not in seen:
            seen.add((m.group("name"), m.group("ver")))
            yield Package("npm", m.group("name"), m.group("ver"), path, direct=False)


@parser("Cargo.lock")
def parse_cargo_lock(path: str, text: str):
    data = toml_loads(text)
    for pkg in data.get("package") or []:
        if pkg.get("name") and pkg.get("version") and pkg.get("source"):
            yield Package("crates.io", pkg["name"], pkg["version"], path, direct=False)


@parser("Cargo.toml")
def parse_cargo_toml(path: str, text: str):
    data = toml_loads(text)
    for table, dev in (("dependencies", False), ("dev-dependencies", True), ("build-dependencies", False)):
        for name, spec in (data.get(table) or {}).items():
            v = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
            if isinstance(spec, dict) and spec.get("package"):
                name = spec["package"]
            exact = v[1:].strip() if v and v.startswith("=") else None
            yield Package("crates.io", name, exact, path, dev=dev)
