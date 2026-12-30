<p align="center">
  <img src="docs/banner.png" alt="MergeVet audit — verified findings, proven by execution" width="100%">
</p>

<p align="center">
  <a href="https://github.com/mergevet/audit/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mergevet/audit/ci.yml?branch=main&label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/Node-%3E%3D20-339933?logo=node.js&logoColor=white" alt="Node >= 20">
  <img src="https://img.shields.io/badge/dependencies-zero-blue" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/patterns-36%2C876-12B681" alt="36,876 patterns">
</p>

**MergeVet audit** is a verified-finding workbench: search curated bug and
security pattern banks, audit a codebase, prove findings by executing them in
a sandbox, and export evidence-backed reports. Findings are proven by
execution, not guessed.

## What it does

- **Pattern-bank search** — hybrid retrieval (embedding similarity + weighted
  keyword coverage) over curated bug/security pattern banks and bundled
  pattern packs, filterable by bank, language, and category.
- **Codebase audit** — a deterministic local scan that surfaces
  `file:line` candidates matched against the pattern banks, plus a client
  for the MergeVet API (open PR review, repository audit, finding proof).
- **Sandbox-verified findings** — run a proof-of-concept in an isolated
  sandbox with an egress allowlist derived from your program scope, so a
  finding is only reported once it actually reproduces.
- **Reports** — structured report drafts with CVSS 3.1 scoring, a preflight
  quality gate (cleanliness, scope, duplicate risk), and export to JSON,
  Markdown, or a webhook you control.
- **Ledger** — a local record of findings and their status, with per-program
  summaries and CSV/Markdown export.

## Requirements

- Node.js >= 20
- No npm dependencies
- The `browser` command additionally needs a Node.js release with a global
  `WebSocket` (Node.js 22+, or Node.js 20.10+ run with
  `--experimental-websocket`) and a local Chrome/Chromium.

Pattern-bank data is not bundled with this repository; it lives in `data/`
(gitignored). The bundled pack under `packs/` works without it. To use bank
data you control, point the fetch script at a local copy or at git URLs:

```bash
AUDIT_BANK_SOURCE_DIR=/path/to/banks npm run fetch-data
# or
AUDIT_BUG_BANK_URL=<git-url> AUDIT_SECURITY_BANK_URL=<git-url> npm run fetch-data
```

## Quick start

```bash
node src/cli.js stats
node src/cli.js search "ssrf redirect metadata endpoint" --top 5
node src/cli.js search "innerHTML user input" --bank security --category xss
node src/cli.js scan ./my-repo --top 25
node src/cli.js cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

## Commands

Run `node src/cli.js --help` for the full list. The main groups:

### Pattern banks and scanning

```bash
audit search <query...> [--bank bug|security|pack] [--lang go] [--category xss] [--top 10] [--json]
audit show <pattern-id> [--json]
audit stats [--categories] [--json]
audit scan <dir|file> [--lang go] [--category xss] [--top 25] [--out scan.json] [--json]
audit cvss <CVSS:3.1/...> [--json]
```

`scan` is a deterministic pre-pass over a repository: it chunks each code
file into overlapping line windows, scores them against the pattern banks,
and prints `file:line` candidates with the matched pattern, root cause, and
the guard that should have been there.

### Programs, reports, and export

```bash
audit program add acme-cloud --name "Acme Cloud" --url https://example.test/acme \
  --scope-in "*.acme.test,api.acme.test" --scope-out "blog.acme.test"
audit program list
audit report init idor-invoice --program acme-cloud
audit report render reports/idor-invoice.json --format markdown --out reports/idor-invoice.md
audit preflight reports/idor-invoice.json --program acme-cloud
audit export reports/idor-invoice.json --format json --out exports/idor-invoice.json
audit export reports/idor-invoice.json --format webhook --dry-run
```

Report drafts cover Summary, Root cause, Steps to reproduce, Evidence,
Impact, Remediation, and References, plus CVSS/CWE metadata. The preflight
gate checks that the final report is free of template artifacts, that the
asset is inside the saved program scope, and that it does not duplicate a
report already in your local corpus (optionally also checking online via
web search with `--online`). Export runs the gate first; `--force` and
`--skip-gate` override it. Where an exported report goes next is your
decision — there is no built-in third-party submission flow.

### Triage and ledger

```bash
audit triage reports/audit-result.json --finding 0 --program acme-cloud --out reports/idor.json --ledger
audit ledger add --program acme-cloud --title "IDOR in invoice API" --asset api.acme.test --severity High --status exported
audit ledger list
audit ledger set <id> --status closed --amount 500
audit ledger summary --by-program
audit ledger export --format csv --out exports/ledger.csv
```

Ledger statuses: `draft`, `exported`, `triaged`, `duplicate`, `accepted`,
`closed`, `rejected`.

### Validation and recon

```bash
audit import https://github.com/owner/repo --ref main --out imports/target.json
audit scope acme-cloud https://api.acme.test/v1/users
audit replay capture.har --program acme-cloud --out evidence/replay.md
audit recon subs acme.test
audit recon crawl https://app.acme.test --program acme-cloud --out recon/acme.json
audit recon js bundle.js
audit recon openapi openapi.json
audit dedupe reports/idor-invoice.json --corpus reports --online
audit poc ./poc.py --program acme-cloud
audit monitor snapshots/acme.json recon/acme.json
audit browser https://app.acme.test --screenshot shot.png
audit semgrep ./target-repo --config p/security-audit --out recon/semgrep.json
audit nuclei https://app.acme.test --program acme-cloud --severity high,critical --json
```

`poc` executes a proof-of-concept in a sandbox whose network egress is
limited to the program's in-scope hosts (plus any `--domain` you add), and
reports the exit code, output, and effective egress policy.

### MergeVet API

```bash
audit api health
audit api banks
audit pr https://github.com/owner/repo/pull/123
audit audit https://github.com/owner/repo --repo owner/repo
audit prove <audit-job-id> <finding-id>
```

Open review needs no key; repository audit and finding proof use
`AUDIT_API_KEY`. `AUDIT_API_BASE_URL` overrides the API endpoint.

## Configuration

Configuration is via environment variables; a `.env` file in the repository
root is loaded automatically when present (keep it mode `600`; it is
gitignored). Everything is optional — unconfigured integrations simply stay
off, and `audit providers` shows what is configured without printing values.

| Variable | Purpose |
|---|---|
| `AUDIT_API_BASE_URL`, `AUDIT_API_KEY`, `AUDIT_API_TENANT` | MergeVet API client |
| `AUDIT_LLM_BASE_URL`, `AUDIT_LLM_MODEL`, `AUDIT_LLM_API_KEY` | Optional OpenAI-compatible LLM helper (`audit ai`, `triage --ai`) |
| `AUDIT_FETCH_API_KEY`, `AUDIT_FETCH_API_URL` | Optional web-fetch service (JS-heavy crawl fallback, search) |
| `AUDIT_SEARCH_API_KEY`, `AUDIT_SEARCH_API_URL` | Optional web-search service (online duplicate check, live monitors) |
| `AUDIT_SANDBOX_API_KEY`, `AUDIT_SANDBOX_API_URL`, `AUDIT_SANDBOX_RUNTIME_URL`, `AUDIT_SANDBOX_TEMPLATE_ID` | Optional sandbox service for proof-of-concept execution |
| `AUDIT_EXPORT_WEBHOOK_URL`, `AUDIT_EXPORT_WEBHOOK_TOKEN` | Default webhook export target |
| `AUDIT_BANK_SOURCE_DIR`, `AUDIT_BUG_BANK_URL`, `AUDIT_SECURITY_BANK_URL` | Pattern-bank data source for `npm run fetch-data` |
| `AUDIT_LEDGER`, `AUDIT_PROGRAMS_DIR` | Local state locations |
| `AUDIT_SEMGREP_BIN`, `AUDIT_NUCLEI_BIN`, `AUDIT_CHROME_PATH` | Local tool binary paths |
| `GITHUB_TOKEN` | Optional, for repository import rate limits |

No endpoint or model is bundled for the optional services: you supply the
base URL and credentials for the services you use.

## Architecture

Outcome-level view; each module is a small, dependency-free unit:

- **Pattern-bank search** — bank/pack loading, a unified index, and hybrid
  retrieval shared by `search` and `scan`.
- **Codebase audit** — deterministic scanning, repository import, scope
  matching with egress allowlists, and the MergeVet API client.
- **Sandbox-verified findings** — proof-of-concept execution in an isolated
  sandbox, with scope-derived network restrictions and normalized results.
- **Reports and ledger** — draft rendering, CVSS scoring, the preflight
  quality gate, report export, and the local findings ledger.
- **Optional integrations** — web fetch, web search, sandbox, local
  scanners, and an LLM helper, each behind a small adapter configured by
  the environment variables above.

Local state is gitignored: `data/`, `programs/`, `reports/`, `imports/`,
`recon/`, `snapshots/`, `evidence/`, `ledger.json`.

## Development

```bash
npm test   # node --test; bank tests skip when data/ is absent
```

## Layout

```
src/banks.js        pattern-bank loading, unified index, hybrid search
src/packs.js        bundled pattern-pack loader
src/scan.js         deterministic repository scan -> file:line candidates
src/client.js       MergeVet API client
src/triage.js       audit finding -> report draft -> ledger entry
src/report.js       report templates and draft helpers
src/preflight.js    report quality gate (cleanliness, scope, duplicates)
src/export.js       report export (JSON, Markdown, webhook)
src/ledger.js       findings ledger, summaries, CSV/Markdown export
src/programs.js     program scope store
src/scope.js        scope matching and egress allowlist
src/poc.js          sandbox proof-of-concept execution
src/recon.js        subdomain, crawl, JS endpoint, and OpenAPI recon
src/dedupe.js       duplicate detection (local corpus + web search)
src/providers/      optional service adapters and local scanner runners
src/cli.js          command-line entry point
packs/              bundled pattern packs (JSONL)
templates/          report templates
scripts/            pattern-bank data fetch
```
