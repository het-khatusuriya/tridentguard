from __future__ import annotations

import re

from ..models import Finding, Severity

_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>\S+)(?:\s+AS\s+\S+)?", re.I)
_USER = re.compile(r"^\s*USER\s+(?P<user>\S+)", re.I)
_PIPE_SH = re.compile(r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b", re.I)
_ADD_URL = re.compile(r"^\s*ADD\s+https?://", re.I)
_APT = re.compile(r"apt(-get)?\s+install\b(?P<rest>[^&;]*)", re.I)
_PIP_UNPINNED = re.compile(r"pip3?\s+install\s+(?P<rest>[^&;|]*)", re.I)
_SECRET_ENV = re.compile(r"^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\w*\s*=?\s*\S+", re.I)


def _lines(text: str):
    """Yield (line_no, logical_line) with backslash continuations joined."""
    buf, start = [], 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        line = raw.rstrip()
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def lint(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    last_user = None
    stages = 0

    for n, line in _lines(text):
        if line.lstrip().startswith("#") or not line.strip():
            continue

        m = _FROM.match(line)
        if m:
            stages += 1
            image = m.group("image")
            if image.lower() == "scratch" or "@sha256:" in image:
                continue
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else None
            if tag is None or tag == "latest":
                out.append(Finding(
                    "docker", Severity.MEDIUM,
                    f"Base image not pinned: {image}",
                    "A floating tag means every build may pull a different image. Pin a tag "
                    "and ideally a digest so builds are reproducible.",
                    path, n, fix=f"FROM {image.split(':')[0]}:<version>@sha256:<digest>",
                    data={"image": image},
                ))
            continue

        m = _USER.match(line)
        if m:
            last_user = m.group("user")
            continue

        if _PIPE_SH.search(line):
            out.append(Finding(
                "docker", Severity.HIGH,
                "Remote script piped straight into a shell",
                "curl | sh executes whatever the server returns at build time. Download, verify "
                "a checksum, then run.", path, n,
                fix="Download the script, check its sha256, then execute it",
            ))
        if _ADD_URL.match(line):
            out.append(Finding(
                "docker", Severity.MEDIUM, "ADD with a URL",
                "ADD fetches without any integrity check and can auto-extract archives. Use "
                "RUN curl with a checksum instead.", path, n,
            ))
        m = _APT.search(line)
        if m and not re.search(r"\S+=\S+", m.group("rest")):
            out.append(Finding(
                "docker", Severity.LOW, "apt packages installed without versions",
                "Unpinned apt installs change under you between builds.", path, n,
                fix="apt-get install -y pkg=1.2.3-1",
            ))
        m = _PIP_UNPINNED.search(line)
        if m:
            rest = m.group("rest")
            if "-r" not in rest and rest.strip() and "==" not in rest:
                out.append(Finding(
                    "docker", Severity.LOW, "pip install without pinned versions",
                    "Pin versions (or use a requirements file with hashes) so the image is "
                    "reproducible.", path, n,
                ))
        if _SECRET_ENV.match(line):
            out.append(Finding(
                "docker", Severity.HIGH, "Secret baked into image via ENV/ARG",
                "ENV and ARG values are stored in image layers and visible with docker history. "
                "Use build secrets or runtime env instead.", path, n,
            ))

    if stages and (last_user is None or last_user in ("root", "0")):
        out.append(Finding(
            "docker", Severity.MEDIUM, "Container runs as root",
            "No USER instruction (or USER root) means a compromised process has root inside the "
            "container, which makes escapes much easier.",
            path, 0, fix="Add a non-root user and `USER app` before CMD", fixable=True,
        ))
    return out
