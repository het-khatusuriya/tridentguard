# Architecture

TridentGuard is a pipeline with one job per stage. Every stage takes plain
Python objects and returns plain Python objects, so each one is unit-tested on
its own and the web UI, CLI and CI entry points share the same code path.

```
URL or path
   │
   ▼
fetch.py ──────────► Snapshot {manifests, code, commit}
   │                      GitHub tarball via the REST API, 40 MB cap,
   │                      4000 file cap, 512 KB per file. Only manifests,
   │                      Dockerfiles, workflows and source files are kept.
   ▼
manifests/ ────────► [Package]        pip, npm, go.mod, Cargo and five lockfile parsers (plugin registry)
   │
   ├─► osv.py ─────► [Finding: vuln]  batch prefilter, then one OSV query per package@version,
   │        │                          SQLite cache, worst severity + smallest fix above current
   │        └─► exploit.py ► annotate  CISA KEV membership (→ critical) and EPSS per CVE
   ├─► registry.py ► [Finding: supply, license] + Package.latest/released/license/behind
   │                                   PyPI, npm, proxy.golang.org, crates.io; direct deps only
   ├─► reach.py ───► annotate          is the vulnerable package imported anywhere?
   ├─► typosquat.py ► [Finding]        Damerau-Levenshtein ≤1 or suffix match vs top-5000 names
   ├─► secrets.py ─► [Finding]         fixed-prefix credentials, plus generic assignments gated
   │                                   on entropy and a placeholder list; test code is downgraded
   └─► lint/ ──────► [Finding]         Dockerfile + GitHub Actions rules
   ▼
policy.py ─────────► Verdict + matched rules   tridentguard.yml from the repo, else built-in
   ▼
explain.py ────────► Summary          model (optional, schema-checked) or rule-based fallback
   ▼
fixes.py ──────────► FixPlan          deterministic rewrites → unified diff → branch + PR
   ▼
export.py ─────────► CycloneDX 1.5 SBOM, SARIF 2.1 (GitHub code scanning)
   ▼
web/app.py  cli.py  action.yml        dashboard, JSON API, SVG badge; CLI with --fail-on; composite Action
```

## Design choices

**Pipeline / chain of stages.** `scan.scan_snapshot` is the only place that
knows the order. Stages are skippable: with no network, OSV lookups degrade to
`info` findings and the rest of the scan still runs.

**Plugin registry for manifests.** `manifests/__init__.py` holds a list of
(glob, parser) pairs filled by a decorator. Adding Cargo or Maven support is a
new module with one decorated function; nothing else changes.

**Rules engine.** A policy is data. `policy.Rule` compiles a `when:` mapping
into a predicate once; `Policy.apply` runs every rule and the strongest
action wins. Teams tune behaviour by editing YAML in their own repo, not by
forking the scanner.

**Deterministic fixes (command objects).** Each `FixAction` rewrites one file
for one finding and nothing else. A `FixPlan` is a list of them; the same plan
produces the diff shown in the UI and the commits in the PR, so what you
review is what gets opened.

**Model behind a schema.** The explainer sends structured findings only
(never repository contents), asks for JSON, validates it with Pydantic, and
falls back to the rule-based summary on any failure. It cannot invent a CVE or
a version because the UI only renders fields the schema allows and the fix
engine never reads the summary.

**Adapters.** GitHub, OSV and the model API each sit behind one small module
using `httpx`. Swapping GitHub for GitLab means a second `fetch` implementation
that returns the same `Snapshot`.

**Cache-aside.** `store.py` keeps OSV answers for six hours and reports for
seven days in SQLite. A re-scan after a push is sub-second because only the
tarball download is repeated.

## Security notes

- Repository input is parsed with a strict regex into owner/repo; outbound
  hosts are fixed: api.github.com, api.osv.dev, pypi.org, registry.npmjs.org,
  proxy.golang.org, crates.io, cisa.gov, api.first.org and api.anthropic.com.
- Secrets are never stored or shown in full; the report carries the first four
  and last two characters.
- Archives are read in memory with size and count caps; files are never
  executed or installed.
- The GitHub token used for pull requests is scoped by the deployer to the
  repositories in `TRIDENTGUARD_PR_ALLOW`; the server refuses PRs elsewhere.
- Rate limit per client address, CSP, `nosniff`, `DENY` framing.
- No source code is stored: only manifests stay in memory for the fix preview,
  and only findings are persisted.

## Scaling

Workers are stateless apart from the SQLite file. Behind a load balancer the
store moves to Postgres with the same four functions; the scan itself is
I/O-bound on the tarball download, so throughput scales with worker count.
Per-package OSV caching means popular packages are fetched once across all
users.
