# TridentGuard

One scan of a GitHub repository, one verdict, the reasons, and the fix as a pull request.

Live: [het-khatusuriya.github.io/tridentguard](https://het-khatusuriya.github.io/tridentguard/) (static reports rebuilt by Actions; run `python -m tridentguard serve` for the interactive version) · Demo target: [tridentguard-demo-app](https://github.com/het-khatusuriya/tridentguard-demo-app)

![ci](https://github.com/het-khatusuriya/tridentguard/actions/workflows/ci.yml/badge.svg)

## What it checks

| | |
|---|---|
| **Known vulnerabilities** | every pinned package against [OSV.dev](https://osv.dev), direct and transitive, with the smallest upgrade that clears all advisories and whether that is a patch, minor or major jump |
| **Exploit data** | CVEs on [CISA's Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) list are promoted to critical and block by default; every CVE carries its [EPSS](https://www.first.org/epss/) probability so a 20% CVE outranks a 0.4% one with the same CVSS |
| **Reachability** | is the vulnerable package imported by the repository's own code, and in which files. Installed-but-unused is reported, not blocked |
| **Package health** | from the registry itself: deprecated, yanked, no release in two years, first published days ago, npm install scripts, copyleft licences, versions behind latest |
| **Typosquats** | names one edit or one common suffix away from the top 5,000 packages on PyPI and npm |
| **Secrets** | cloud keys, API tokens, private keys, database URLs with passwords, and high-entropy hard-coded credentials, masked in the report |
| **GitHub Actions** | `pull_request_target` with a checkout of the PR head, actions not pinned to a commit, missing `permissions`, event data interpolated into `run:` |
| **Dockerfiles** | floating base tags, `curl \| sh`, `ADD` from a URL, unpinned apt/pip, secrets in `ENV`/`ARG`, running as root |

Manifests: `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `Cargo.toml`, `Cargo.lock`.

A `tridentguard.yml` in the scanned repo decides what blocks and what warns. The fix is one reviewable diff across all files, and a pull request where the server is allowed to open one. Reports export as JSON, CycloneDX SBOM and SARIF. Nothing from the scanned repository is installed or executed.

## Run it

```
pip install -r requirements.txt
python -m tridentguard scan het-khatusuriya/tridentguard-demo-app   # CLI
python -m tridentguard scan . --fail-on block                       # in CI
python -m tridentguard scan . --diff                                # print the fix
python -m tridentguard scan . --sbom bom.json --sarif out.sarif     # exports
python -m tridentguard serve                                        # dashboard on :8000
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
| `ANTHROPIC_API_KEY` | model-written summary; without it a rule-based summary is used |
| `TRIDENTGUARD_DB` | SQLite path (default `tridentguard.db`) |
| `TRIDENTGUARD_RATE` | scans per address per 10 minutes (default 12) |

## GitHub Action

```yaml
name: supply chain
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  tridentguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: het-khatusuriya/tridentguard@main
        with:
          fail-on: block
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: tridentguard.sarif
```

Findings then appear in the repository's Security tab and inline on pull requests.

## Policy

Drop a `tridentguard.yml` in your repo. Each rule is a filter over findings and an action; any `block` match blocks, otherwise any `warn` match warns.

```yaml
version: 1
rules:
  - name: exploited-in-the-wild
    when: {kind: vuln, exploited: true}
    action: block
  - name: no-secrets
    when: {kind: secret, min_severity: high}
    action: block
  - name: high-vuln-in-use
    when: {kind: vuln, min_severity: high, reachable: true}
    action: block
  - name: copyleft
    when: {kind: license}
    action: warn
ignore: [GHSA-xxxx-xxxx-xxxx, some-package]
```

Filters: `kind` (vuln, typosquat, supply, license, secret, docker, actions), `min_severity`, `reachable`, `exploited`, `title_contains`, `package`. The default policy is served at `/policy.yml`.

## API

| route | |
|---|---|
| `POST /scan` (form `repo`) | scan and redirect to the report |
| `GET /r/{id}` · `.json` · `.sbom.json` · `.sarif` | report as HTML, JSON, CycloneDX 1.5, SARIF 2.1 |
| `POST /r/{id}/pr` | open the fix PR (allow-listed repos only) |
| `GET /api/scan?repo=owner/repo` | JSON in one call |
| `GET /badge/{owner}/{repo}.svg` | verdict badge for a README, cached an hour |

## Layout

```
tridentguard/
  fetch.py        GitHub tarball -> Snapshot (caps on size and file count)
  manifests/      parser registry: pip, npm, gomod, locks
  osv.py          advisory lookup, cache, fix-version selection
  exploit.py      CISA KEV list and EPSS scores
  registry.py     PyPI / npm / proxy.golang.org / crates.io metadata
  reach.py        is the package imported anywhere
  typosquat.py    edit distance against top package names
  secrets.py      credential patterns with placeholder and entropy filters
  lint/           docker.py, actions.py
  policy.py       YAML rules -> verdict
  explain.py      summary (model with schema check, or local rules)
  fixes.py        deterministic rewrites, diff, pull request
  export.py       CycloneDX and SARIF
  scan.py         the pipeline
  web/            FastAPI app, templates, css
  cli.py
action.yml        composite GitHub Action
scripts/          build_site.py renders the dashboard as static pages
tests/            pytest; OSV, registries and GitHub mocked with respx
bench/            run.py and RESULTS.md
docs/             architecture.md
```

See [docs/architecture.md](docs/architecture.md) for the design and [bench/RESULTS.md](bench/RESULTS.md) for timings.

## Tests

```
pip install -r requirements-dev.txt
pytest
```

CI runs the tests and then gates this repository with its own policy.

## Limits

Public GitHub repositories only. Reachability is import-level, not a call graph. Registry health is checked for direct dependencies; lockfile packages get vulnerability lookups and appear in the SBOM. The typosquat check is a heuristic against popular names. Secret detection reports patterns, so a value that looks random but is not a credential can still be listed.

## Notes

Built by Het Khatusuriya for the ActTrident AI Hackathon 2026. Coding assistants (Claude) and Perplexity were used during development for boilerplate and research; the design, the detection rules and the code were written and reviewed by the author. MIT licensed.
