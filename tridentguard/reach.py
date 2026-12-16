"""Is a vulnerable package actually imported anywhere?

Not real reachability analysis, but "installed and never imported" versus
"imported in 12 files" changes how urgent a fix is, and it costs nothing.
"""
from __future__ import annotations

import re

from .models import Finding

_PY_ALIASES = {
    "pillow": "PIL", "beautifulsoup4": "bs4", "pyyaml": "yaml", "scikit-learn": "sklearn",
    "opencv-python": "cv2", "python-dateutil": "dateutil", "psycopg2-binary": "psycopg2",
    "attrs": "attr", "python-jose": "jose", "pyjwt": "jwt", "msgpack-python": "msgpack",
}


_SRC = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs")


def _py_module(name: str) -> str:
    return _PY_ALIASES.get(name.lower(), name.lower().replace("-", "_"))


def _patterns(ecosystem: str, name: str) -> list[re.Pattern]:
    if ecosystem == "PyPI":
        mod = re.escape(_py_module(name))
        return [re.compile(rf"^\s*(from\s+{mod}(\.|\s)|import\s+{mod}(\s|$|,|\.))", re.M)]
    if ecosystem == "npm":
        n = re.escape(name)
        return [re.compile(rf"""(require\(\s*['"]{n}(/[^'"]*)?['"]\s*\)|from\s+['"]{n}(/[^'"]*)?['"])""")]
    if ecosystem == "Go":
        n = re.escape(name)
        return [re.compile(rf'"{n}(/[^"]*)?"')]
    if ecosystem == "crates.io":
        n = re.escape(name.replace("-", "_"))
        return [re.compile(rf"\b(use\s+{n}\b|{n}::|extern\s+crate\s+{n}\b)")]
    return []


def annotate(findings: list[Finding], code: dict[str, str]) -> None:
    if not code:
        return
    for f in findings:
        if f.kind != "vuln" or not f.package:
            continue
        pats = _patterns(f.data.get("ecosystem", ""), f.package)
        if not pats:
            continue
        hits = [path for path, text in code.items()
                if path.endswith(_SRC) and any(p.search(text) for p in pats)]
        f.reachable = bool(hits)
        f.data["imported_in"] = hits[:8]
        f.data["import_count"] = len(hits)
