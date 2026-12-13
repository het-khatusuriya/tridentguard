from tridentguard.lint import actions, docker


def titles(findings):
    return [f.title for f in findings]


def test_dockerfile_findings():
    text = ("FROM python:latest\nRUN curl -sSL https://x/i.sh | sh\n"
            "RUN apt-get install -y curl\nENV API_TOKEN=abc\nCMD python app.py\n")
    t = titles(docker.lint("Dockerfile", text))
    assert "Base image not pinned: python:latest" in t
    assert "Remote script piped straight into a shell" in t
    assert "Secret baked into image via ENV/ARG" in t
    assert "Container runs as root" in t


def test_dockerfile_clean():
    text = "FROM python:3.12-slim@sha256:" + "a" * 64 + "\nRUN useradd app\nUSER app\nCMD [\"x\"]\n"
    assert docker.lint("Dockerfile", text) == []


def test_dockerfile_line_continuation():
    text = "FROM alpine:3.19\nRUN apk add --no-cache \\\n    curl && curl -s https://x | sh\nUSER nobody\n"
    f = docker.lint("Dockerfile", text)
    assert [x.line for x in f if "piped" in x.title] == [2]


WF = """on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@1a4442cacd436585916779262731d5b162bc6ec7 # v3
      - run: echo "${{ github.event.pull_request.title }}"
"""


def test_workflow_findings():
    f = actions.lint(".github/workflows/ci.yml", WF)
    t = titles(f)
    assert "pull_request_target checks out the PR head" in t
    assert "Action not pinned to a commit: actions/checkout@v4" in t
    assert not any("setup-node" in x for x in t)
    assert "Untrusted input interpolated into a run script" in t
    assert "Job 'build' has no permissions block" in t
    assert next(x for x in f if "checkout@v4" in x.title).line == 6


def test_workflow_with_permissions_and_sha_is_clean():
    text = ("on: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@" + "b" * 40 + "\n      - run: make\n")
    assert actions.lint(".github/workflows/ci.yml", text) == []


def test_invalid_yaml():
    f = actions.lint(".github/workflows/ci.yml", "on: [\n")
    assert len(f) == 1 and "not valid YAML" in f[0].title
