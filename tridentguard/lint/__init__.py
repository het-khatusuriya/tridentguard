"""File linters: Dockerfiles and GitHub Actions workflows."""
from __future__ import annotations

from ..models import Finding
from . import docker, actions


def lint_all(files: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for path, text in files.items():
        name = path.rsplit("/", 1)[-1]
        if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile"):
            out.extend(docker.lint(path, text))
        elif path.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            out.extend(actions.lint(path, text))
    return out
