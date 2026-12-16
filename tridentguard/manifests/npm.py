from __future__ import annotations

import json
import re

from ..models import Package
from . import parser

_EXACT = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.]+)?)$")


def _version(spec: str) -> str | None:
    spec = spec.strip()
    m = _EXACT.match(spec)
    return m.group(1) if m else None


@parser("package.json")
def parse_package_json(path: str, text: str):
    data = json.loads(text)
    for field, dev in (("dependencies", False), ("devDependencies", True)):
        for name, spec in (data.get(field) or {}).items():
            if not isinstance(spec, str) or spec.startswith(("file:", "link:", "git", "http")):
                continue
            yield Package("npm", name, _version(spec), path, dev=dev)


@parser("package-lock.json")
def parse_package_lock(path: str, text: str):
    data = json.loads(text)
    seen = set()
    for key, meta in (data.get("packages") or {}).items():
        if not key or not isinstance(meta, dict):
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if (name, version) in seen or not version:
            continue
        seen.add((name, version))
        yield Package("npm", name, version, path, dev=bool(meta.get("dev")), direct=False)
