"""Manifest parsers. Each one turns a file into a list of Package objects.

Register a parser with @parser(...) and it is picked up automatically by
filename, so adding an ecosystem means adding one module here.
"""
from __future__ import annotations

import fnmatch
from typing import Callable, Iterable

from ..models import Package

Parser = Callable[[str, str], Iterable[Package]]

_registry: list[tuple[str, Parser]] = []


def parser(*patterns: str):
    def wrap(fn: Parser) -> Parser:
        for p in patterns:
            _registry.append((p, fn))
        return fn
    return wrap


def find_parser(path: str) -> Parser | None:
    name = path.rsplit("/", 1)[-1]
    for pattern, fn in _registry:
        if fnmatch.fnmatch(name, pattern):
            return fn
    return None


def parse_all(files: dict[str, str]) -> list[Package]:
    out: list[Package] = []
    for path, text in files.items():
        fn = find_parser(path)
        if fn is None:
            continue
        try:
            out.extend(fn(path, text))
        except Exception:
            # a broken manifest shouldn't kill the scan; the lint stage flags it
            continue
    return out


from . import pip, npm, gomod, locks  # noqa: E402,F401  (registers parsers)
