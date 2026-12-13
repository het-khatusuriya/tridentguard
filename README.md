# TridentGuard

Scan a repository's supply chain, get a PASS / WARN / BLOCK verdict from a policy you control, and get the fix as a pull request.

Live: _coming shortly_ · Demo target: [tridentguard-demo-app](https://github.com/het-khatusuriya/tridentguard-demo-app)

![ci](https://github.com/het-khatusuriya/tridentguard/actions/workflows/ci.yml/badge.svg)

## What it does

Given a public GitHub repo (or a local checkout), TridentGuard

- parses `requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json`, `go.mod`
- looks every pinned package up on [OSV.dev](https://osv.dev) and works out the smallest upgrade that clears all advisories
- checks whether the vulnerable package is actually imported by your code, so "installed but unused" is ranked below "used in three files"
- flags package names one edit or one suffix away from the top 5,000 on PyPI and npm (typosquats)
- lints Dockerfiles: floating base tags, `curl | sh`, secrets in `ENV`, root user, unpinned installs
- lints GitHub Actions: actions not pinned to a commit, `pull_request_target` + checkout, missing `permissions`, shell injection from event data
- applies `tridentguard.yml` from the repo (or the built-in default) to decide the verdict
- explains the result in plain language and lists what to fix first
- generates the fix as a reviewable diff and, where allowed, opens a pull request

Nothing is installed or executed from the scanned repository. Only manifests and import lines are read, and only findings are stored.

## Run it

```
pip install -r requirements.txt
python -m tridentguard scan het-khatusuriya/tridentguard-demo-app        # CLI
python -m tridentguard scan . --fail-on block                            # in CI
python -m tridentguard scan . --diff                                     # show the fix
python -m tridentguard serve                                             # dashboard on :8000
```

Docker:

```
docker build -t tridentguard .
docker run -p 7860:7860 tridentguard
```

Environment variables, all optional:

| variable | effect |
|---|---|
| `GITHUB_TOKEN` | higher API rate limit; required to open pull requests |
| `TRIDENTGUARD_PR_ALLOW` | comma-separated `owner/repo` list the server may open PRs on |
| `ANTHROPIC_API_KEY` | use a model for the summary; without it a rule-based summary is used |
| `TRIDENTGUARD_DB` | SQLite path (default `tridentguard.db`) |
| `TRIDENTGUARD_RATE` | scans per address per 10 minutes (default 12) |

## Policy

Drop a `tridentguard.yml` in your repo. Each rule is a filter over findings and an action.

```yaml
version: 1
rules:
  - name: no-typosquats
    when: {kind: typosquat}
    action: block
  - name: high-vuln-in-use
    when: {kind: vuln, min_severity: high, reachable: true}
    action: block
  - name: pin-actions
    when: {kind: actions, title_contains: "not pinned"}
    action: warn
ignore: [GHSA-xxxx-xxxx-xxxx, some-package]
```

Filters: `kind` (vuln, typosquat, docker, actions), `min_severity`, `reachable`, `title_contains`, `package`. The default policy is served at `/policy.yml`.

## HTTP API

| route | |
|---|---|
| `POST /scan` (form `repo`) | scan and redirect to the report |
| `GET /r/{id}` · `GET /r/{id}.json` | report, HTML or JSON |
| `POST /r/{id}/pr` | open the fix PR (allow-listed repos only) |
| `GET /api/scan?repo=owner/repo` | JSON in one call |
| `GET /badge/{owner}/{repo}.svg` | verdict badge for a README, cached an hour |

## Layout

```
tridentguard/
  fetch.py        GitHub tarball → Snapshot (caps on size and file count)
  manifests/      parser registry: pip, npm, gomod
  osv.py          advisory lookup, cache, fix-version selection
  reach.py        is the package imported anywhere
  typosquat.py    edit distance against top package names
  lint/           docker.py, actions.py
  policy.py       YAML rules → verdict
  explain.py      summary (model with schema check, or local rules)
  fixes.py        deterministic rewrites, diff, pull request
  scan.py         the pipeline
  web/            FastAPI app, templates, css
  cli.py
tests/            pytest, OSV and GitHub mocked with respx
bench/            run.py and RESULTS.md
docs/             architecture.md
```

See [docs/architecture.md](docs/architecture.md) for the design and [bench/RESULTS.md](bench/RESULTS.md) for timings.

## Tests

```
pip install -r requirements-dev.txt
pytest
```

CI runs the tests and then gates the repository with its own policy (`tridentguard scan . --fail-on block`).

## Limits

Public GitHub repos only. Python, npm and Go manifests; no lockfile resolution for transitive dependencies beyond `package-lock.json`. Reachability is import-level, not call-graph. The typosquat check is a heuristic against popular names, not a registry lookup.

## Notes

Built by Het Khatusuriya for the ActTrident AI Hackathon 2026. Coding assistants (Claude) and Perplexity were used during development for boilerplate and research; the design, the detection rules and the code were written and reviewed by the author. MIT licensed.
