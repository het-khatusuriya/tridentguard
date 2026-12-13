from __future__ import annotations

import re

from ..models import Package
from . import parser

_LINE = re.compile(r"^\s*(?P<mod>[\w./~-]+)\s+(?P<ver>v[\w.+-]+)(\s*//.*)?$")


@parser("go.mod")
def parse_go_mod(path: str, text: str):
    in_block = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):]
        elif not in_block:
            continue
        if "// indirect" in line:
            continue
        m = _LINE.match(line)
        if m:
            yield Package("Go", m.group("mod"), m.group("ver"), path, n)
