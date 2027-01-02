# AGENTS.md

Guide for coding agents working in `maple-slop/ast` (the public bug bounty asset inventory repository).

## Project Overview

`assets` is a Go CLI that scrapes public bug bounty program scopes, runs continuous subdomain/HTTP enumeration, takes DNS resolution snapshots, and compiles clean scope lists.

- **CLI entrypoint**: `main.go` -> `cmd/root.go` (`scrape`, `import-csv`, `enum`, `dns`, `status`, `readme`)
- **Platforms & scrapers**: `internal/platform/` (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `hackenproof`, `independent`) + HackerOne CSV importer (`internal/platform/hackerone/csv.go`)
- **Storage**: `internal/store/` — deterministic zstd-compressed (`*.zst`) files under `results/` (or `--results-dir`)
- **`independent` platform**: combines self-hosted/unscraped programs from two sources: the community-maintained [`Lissy93/bug-bounties`](https://github.com/Lissy93/bug-bounties) `independent-programs.yml` and [`projectdiscovery/public-bugbounty-programs`](https://github.com/projectdiscovery/public-bugbounty-programs) `dist/data.json` (filtering out entries hosted on the 5 scraped platforms and merging overlapping programs by slug + canonical URL). For Lissy93's free-text scope fields, `internal/platform/independent/scope.go` extracts hosts/URLs/wildcards heuristically (best effort) and keeps anything else verbatim as `OTHER`. Out-of-scope prose is only turned into host exclusions when the line is essentially just hosts, so a sentence mentioning the program's own domain never excludes it. ProjectDiscovery's bare apex `domains` become eligible `*.domain` wildcards.
- **Enumeration & DNS**: `internal/runner/`, `internal/dnscheck/`, `internal/tools/`, `internal/takeover/`
- **Query & ops scripts**: `scripts/compile_scope.py`, `scripts/lookup.py`, `scripts/stats.py`, `scripts/push-data.sh`, `scripts/trigger-workflows.sh`

## Data Branch & Storage Model

- **Code** lives on `main`. **Data** lives on an orphan, single-commit `data` branch so git history never grows.
- Locally, `make data` checks out `origin/data` as a git worktree at `results/` (gitignored on `main`).
- All data files are stored zstd-compressed (`<name>.zst`) via `internal/store/data.go` (`ReadData`, `WriteData`, `WriteIfChanged`). Compression uses fixed single-threaded settings so identical logical content produces byte-identical output.
- All CLI subcommands respect `--results-dir` (and `results_dir` in YAML `--config`).
- `scripts/push-data.sh` atomically replaces only the caller's owned paths on `data` with `--force-with-lease` retry. It supports `RESULTS_DIR` and `DATA_BRANCH` env overrides and bootstraps `data` on a fresh repo.

## Optional `private/` Submodule Boundary

- `.gitmodules` defines an optional submodule at `private/` with `ignore = all`.
- Standard clones (`git clone ...`) and public GitHub Actions (`actions/checkout` with default `submodules: false`) leave `private/` empty and must always work without access to it.
- `scripts/compile_scope.py` and `scripts/lookup.py` automatically read `private/results/` when present, alongside `results/`, and support `--public-only`, `--private-only`, and repeatable `--results-dir`.
- **Never** commit private program names, handles, scopes, logs, or private setup instructions into this public repository, and **never** casually bump the `private` gitlink commit pointer.

## CI, Workflows & Scheduling

- `.github/workflows/ci.yml`: runs on `main` push/PR and checks `gofmt -d -s .`, `go vet ./...`, `go build ./...`, and `go test -race ./...`. Always run these before committing Go changes.
- `.github/workflows/scrape.yml`: daily at `12:00 UTC` — scrapes all 6 public platforms, updates `platforms`, `aggregates`, `index.json.zst` on `data`, and updates `README.md` on `main`.
- `.github/workflows/enum.yml`: every 6h (`00/06/12/18 UTC`) — 6-platform matrix, incremental (`--scan-every 48h --deep-every 336h --budget 270m --program-timeout 120m --deadline 320m`), publishes `enum/<platform>`.
- `.github/workflows/dns.yml`: every 6h (`03/09/15/21 UTC`) — 6-platform matrix (`--every 24h --budget 35m`), publishes `dns/<platform>`.
- **Crontab scheduling**: GitHub does not trigger `schedule:` runs on this repo, so `scripts/trigger-workflows.sh` is invoked hourly by local crontab (`0 * * * * ... >>~/.cache/ast-cron.log 2>&1`) and triggers due workflows via `gh workflow run -R maple-slop/ast`.

## Common Commands

```bash
make build                          # build ./assets binary
make fmt && make vet && make test   # format, vet, and race-tested unit tests
make data                           # check out or refresh results/ from origin/data
./assets status                     # show per-platform counts and enum coverage
scripts/stats.py                    # detailed per-platform enum/DNS completeness and gaps
scripts/lookup.py example.com       # match host against scopes + enum data
scripts/compile_scope.py --resolved # compile resolved in-scope hostnames
```
