# Benchmark

Date: 2026-12-13. Python 3.10.11 on Windows, home broadband, GITHUB_TOKEN set, OSV cache cleared before the run. Each repo scanned twice: cold, then with advisory results cached (what a re-scan after a push looks like).

| repo | files | packages (pinned) | findings | verdict | fetch | OSV cold | OSV warm | total cold | total warm |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| het-khatusuriya/tridentguard-demo-app | 8 | 13 (13) | 24 | BLOCK | 2.6s | 3.8s | 0.06s | 6.5s | 1.8s |
| psf/requests | 128 | 6 (2) | 0 | PASS | 4.6s | 0.6s | 0.00s | 5.3s | 3.4s |
| pallets/flask | 236 | 21 (21) | 3 | BLOCK | 2.5s | 1.5s | 0.01s | 4.1s | 2.4s |
| expressjs/express | 216 | 44 (8) | 1 | PASS | 2.1s | 0.6s | 0.00s | 3.3s | 2.3s |
| gin-gonic/gin | 130 | 15 (15) | 18 | WARN | 1.9s | 1.1s | 0.00s | 3.1s | 1.9s |
| tiangolo/fastapi | 3302 | 0 (0) | 93 | WARN | 10.7s | 0.0s | 0.00s | 10.9s | 10.9s |
| axios/axios | 536 | 1294 (1246) | 12 | WARN | 2.7s | 10.1s | 0.07s | 14.3s | 4.5s |
| pallets/jinja | 107 | 0 (0) | 4 | PASS | 2.1s | 0.0s | 0.00s | 2.1s | 2.0s |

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
- medium: express 4.17.1 has 2 known vulnerabilities
- medium: requests 2.25.1 has 4 known vulnerabilities (imported)
- medium: jinja2 2.11.2 has 5 known vulnerabilities
- low: apt packages installed without versions

Zero findings on psf/requests, which pins its actions to SHAs and has no pinned, vulnerable dependencies, is the expected result, not a miss.
