# Benchmark

Date: 2026-12-16. Python 3.10.11 on Windows, home broadband, GITHUB_TOKEN set, OSV cache cleared before the run. Each repo scanned twice: cold, then with advisory results cached (what a re-scan after a push looks like).

| repo | files | packages (pinned) | findings | verdict | fetch | OSV cold | OSV warm | total cold | total warm |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| het-khatusuriya/tridentguard-demo-app | 9 | 14 (14) | 31 | BLOCK | 4.0s | 3.9s | 0.05s | 9.5s | 2.9s |
| psf/requests | 128 | 12 (2) | 1 | PASS | 8.1s | 0.7s | 0.00s | 9.2s | 6.6s |
| pallets/flask | 236 | 35 (21) | 3 | BLOCK | 3.1s | 1.7s | 0.03s | 5.8s | 3.8s |
| expressjs/express | 216 | 44 (8) | 6 | WARN | 2.6s | 3.6s | 0.01s | 7.4s | 3.1s |
| gin-gonic/gin | 130 | 15 (15) | 20 | WARN | 2.7s | 1.2s | 0.01s | 4.9s | 3.2s |
| tiangolo/fastapi | 3303 | 45 (0) | 97 | WARN | 16.5s | 0.8s | 0.00s | 21.5s | 17.3s |
| axios/axios | 536 | 1294 (1246) | 17 | BLOCK | 3.8s | 12.2s | 0.23s | 24.0s | 11.7s |
| pallets/jinja | 107 | 2 (0) | 4 | PASS | 2.5s | 0.3s | 0.00s | 3.5s | 3.0s |

Fetch time is the GitHub tarball download and dominates; everything after it is local except the OSV queries, which run eight at a time and are cached for six hours per package@version.

## Detection check

The demo app is seeded with known problems. Every one of them is reported:

- critical: pull_request_target checks out the PR head
- critical: minimist 1.2.5 has 1 known vulnerability
- critical: pyyaml 5.3.1 has 1 known vulnerability (imported)
- critical: pillow 8.1.0 has 71 known vulnerabilities (imported)
- high: Workflow triggers on pull_request_target
- high: Untrusted input interpolated into a run script
- high: Remote script piped straight into a shell
- high: Secret baked into image via ENV/ARG
- high: Database URL with password in settings.py
- high: AWS access key in settings.py
- high: Possible typosquat: loadsh
- high: Possible typosquat: reqeusts
- high: lodash 4.17.15 has 5 known vulnerabilities
- high: axios 0.21.1 has 24 known vulnerabilities
- high: flask 2.0.1 has 2 known vulnerabilities (imported)
- high: gunicorn 20.1.0 has 2 known vulnerabilities
- medium: Job 'test' has no permissions block
- medium: Action not pinned to a commit: actions/checkout@v4
- medium: Action not pinned to a commit: actions/setup-python@v5
- medium: Action not pinned to a commit: tj-actions/changed-files@v45
- medium: Container runs as root
- medium: Base image not pinned: python:latest
- medium: loadsh is deprecated
- medium: node-sass is deprecated
- medium: node-sass runs a script on npm install
- medium: express 4.17.1 has 2 known vulnerabilities
- medium: node-sass 4.14.1 has 1 known vulnerability
- medium: requests 2.25.1 has 4 known vulnerabilities (imported)
- medium: jinja2 2.11.2 has 5 known vulnerabilities
- low: apt packages installed without versions
- low: loadsh has had no release since 2022-12-13

A PASS on psf/requests, which pins its actions to SHAs and has no pinned, vulnerable dependencies, is the expected result, not a miss; its one finding is a stale dev dependency.
