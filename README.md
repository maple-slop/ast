<div align="center">

# Assets

Continuously updated bug bounty asset inventory — scope + enumeration.

[![Go](https://img.shields.io/badge/go-1.24+-00ADD8.svg?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE.md)
[![Stars](https://img.shields.io/github/stars/maple-slop/assets?style=flat&logo=github)](https://github.com/maple-slop/assets/stargazers)
[![Forks](https://img.shields.io/github/forks/maple-slop/assets?style=flat&logo=github)](https://github.com/maple-slop/assets/network/members)
[![Issues](https://img.shields.io/github/issues/maple-slop/assets?style=flat&logo=github)](https://github.com/maple-slop/assets/issues)
[![Last Commit](https://img.shields.io/github/last-commit/maple-slop/assets?style=flat&logo=github)](https://github.com/maple-slop/assets/commits/main)

</div>

## Installation

```bash
git clone https://github.com/maple-slop/assets.git
cd assets
make build
install -Dm755 assets "$HOME/.local/bin/assets"
```

or download from [releases](https://github.com/maple-slop/assets/releases).

Optional enumeration tools (subfinder, httpx, naabu, dnsx, tlsx):

```bash
make tools
# Optional deeper subdomain discovery (Amass and Alterx)
make tools-deep
```

## Usage

```bash
# Scrape all platforms into results/ (see Data below)
assets scrape

# Scrape one platform
assets scrape --platform yeswehack

# Run asset enumeration on one program
assets enum --handle security --platform hackerone

# Add Amass, DNS word guesses, Alterx permutations, and all Subfinder sources
assets enum --handle security --platform hackerone --deep

# Only Amass on top of Subfinder's default sources
assets enum --platform hackerone --discovery amass

# Incremental run (as in CI): only due programs/wildcards, stalest first, 4.5h budget
assets enum --platform hackerone --discovery amass --scan-every 48h --deep-every 336h --deep-max-wildcards 20 --budget 270m

# Full enum pipeline with ports, DNS, TLS
assets enum --ports --dns --tls

# DNS snapshot of enumerated hosts into results/dns/ (as in CI: each program once a day)
assets dns --platform hackerone --every 24h --budget 35m

# Quick status of scraped data
assets status

# Regenerate this README
assets readme
```

## Options

| Flag | Description |
|------|-------------|
| `-p, --platform` | Limit scrape to specific platforms (repeatable) |
| `--handle` | Limit enum to one program handle |
| `--ports` | Enable naabu port scan |
| `--dns` | Enable dnsx DNS records lookup |
| `--tls` | Enable tlsx TLS info collection |
| `--deep` | Add Amass, DNS word guesses, Alterx permutations, and all Subfinder sources |
| `--discovery` | Extra discovery steps: `all-sources`, `amass`, `dnsx-brute`, `alterx` (comma list) |
| `--scan-every` | Skip programs whose last completed scan is newer than this (e.g. `48h`) |
| `--deep-every` | Re-run extra discovery on a wildcard only after this long (e.g. `336h`) |
| `--deep-max-wildcards` | Extra discovery on at most N wildcards per program per run |
| `--budget` | Stop starting new programs after this long (e.g. `270m`) |
| `--concurrency` | Programs processed in parallel (default 4) |
| `--threads` | Concurrent httpx workers (default 100) |
| `--limit` | Process at most N programs (0 = all) |
| `--silent` | Suppress info logs |
| `--verbose` | Debug logs with per-request timing |
| `--config` | Path to YAML config |

## Data

| Platform | Programs |
|----------|---------:|
| HackerOne | 590 |
| Bugcrowd | 296 |
| Intigriti | 166 |
| YesWeHack | 45 |
| HackenProof | 299 |
| Independent | 483 |
| **Total** | **1879** |

Data is kept on the `data` branch, not on `main`. Every file is zstd-compressed (`<name>.zst`), and the branch holds a single commit that each CI run replaces, so the repository does not grow with every update.

```bash
# Check out the data branch at results/, where the CLI and scripts expect it
make data

# Read a file
zstdcat results/aggregates/wildcards.txt.zst
# (intigriti handles are <company>/<program>, one folder deeper)
find results/enum -name hostnames.txt.zst -exec zstdgrep -h example.com {} +
```

Layout under `results/` (each file with a `.zst` suffix):

- `platforms/<platform>.json` — scraped programs and scopes
- `aggregates/{domains,wildcards,api,android,ios}.txt` — eligible assets across platforms
- `enum/<platform>/<handle>/hostnames.txt` — cumulative candidate hostnames from scope and discovery sources
- `enum/<platform>/<handle>/discovery.jsonl` — hostname, source, and input for each discovery
- `enum/<platform>/<handle>/alive.jsonl` — httpx output (status, title, tech, IP, ASN)
- `enum/<platform>/<handle>/permutations.txt` — Alterx guesses that did not resolve (with `--discovery alterx`)
- `enum/<platform>/<handle>/{ports,dns,tls}.jsonl` — naabu / dnsx / tlsx output (with `--ports` / `--dns` / `--tls`)
- `enum/<platform>/<handle>/meta.json` — program metadata, first/last seen, last scan times
- `enum/<platform>/takeover.jsonl` — possible subdomain takeover drift
- `dns/<platform>/<handle>/resolved.txt` — hosts from `hostnames.txt` that resolved at the last `assets dns` run, wildcard answers excluded
- `dns/<platform>/<handle>/dns.jsonl` — A / AAAA / CNAME of each resolving host, with a `wildcard` flag
- `dns/<platform>/<handle>/meta.json` — snapshot time and counts
- `dns/<platform>/<handle>/{partial.jsonl,progress.json}` — work in progress while a large program is checked over several runs

## Credits & References

- [arkadiyt/bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) — pioneering bug bounty scope dataset
- [Lissy93/bug-bounties](https://github.com/Lissy93/bug-bounties) — independent program directory (`independent` platform, MIT © Alicia Sykes)
- [projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) — self-hosted & unscraped program scopes (`independent` platform)
- [trickest/inventory](https://github.com/trickest/inventory) — continuous enumeration inspiration
- [trickest/resolvers](https://github.com/trickest/resolvers) — curated DNS resolver list
- [ProjectDiscovery](https://github.com/projectdiscovery) — subfinder, httpx, naabu, dnsx, tlsx

## License

MIT License
