package readme

import (
	"fmt"
	"strings"

	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/store"
)

func Generate(path string, all map[string][]platform.Program, _ string) error {
	var b strings.Builder

	b.WriteString(`<div align="center">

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

`)
	b.WriteString("```bash\n")
	b.WriteString("git clone https://github.com/maple-slop/assets.git\ncd assets\nmake build\ninstall -Dm755 assets \"$HOME/.local/bin/assets\"\n")
	b.WriteString("```\n\n")
	b.WriteString("or download from [releases](https://github.com/maple-slop/assets/releases).\n\n")

	b.WriteString("Optional enumeration tools (subfinder, httpx, naabu, dnsx, tlsx):\n\n")
	b.WriteString("```bash\n")
	b.WriteString("make tools\n")
	b.WriteString("# Optional deeper subdomain discovery (Amass and Alterx)\nmake tools-deep\n")
	b.WriteString("```\n\n")

	b.WriteString("## Usage\n\n")
	b.WriteString("```bash\n")
	b.WriteString("# Scrape all platforms into results/ (see Data below)\n")
	b.WriteString("assets scrape\n\n")
	b.WriteString("# Scrape one platform\n")
	b.WriteString("assets scrape --platform yeswehack\n\n")
	b.WriteString("# Run asset enumeration on one program\n")
	b.WriteString("assets enum --handle security --platform hackerone\n\n")
	b.WriteString("# Add Amass, DNS word guesses, Alterx permutations, and all Subfinder sources\n")
	b.WriteString("assets enum --handle security --platform hackerone --deep\n\n")
	b.WriteString("# Only Amass on top of Subfinder's default sources\n")
	b.WriteString("assets enum --platform hackerone --discovery amass\n\n")
	b.WriteString("# Incremental run (as in CI): only due programs/wildcards, stalest first, 4.5h budget\n")
	b.WriteString("assets enum --platform hackerone --discovery amass --scan-every 48h --deep-every 336h --deep-max-wildcards 20 --budget 270m\n\n")
	b.WriteString("# Full enum pipeline with ports, DNS, TLS\n")
	b.WriteString("assets enum --ports --dns --tls\n\n")
	b.WriteString("# DNS snapshot of enumerated hosts into results/dns/ (as in CI: each program once a day)\n")
	b.WriteString("assets dns --platform hackerone --every 24h --budget 35m\n\n")
	b.WriteString("# Quick status of scraped data\n")
	b.WriteString("assets status\n\n")
	b.WriteString("# Regenerate this README\n")
	b.WriteString("assets readme\n")
	b.WriteString("```\n\n")

	b.WriteString("## Options\n\n")
	b.WriteString("| Flag | Description |\n")
	b.WriteString("|------|-------------|\n")
	b.WriteString("| `-p, --platform` | Limit scrape to specific platforms (repeatable) |\n")
	b.WriteString("| `--handle` | Limit enum to one program handle |\n")
	b.WriteString("| `--ports` | Enable naabu port scan |\n")
	b.WriteString("| `--dns` | Enable dnsx DNS records lookup |\n")
	b.WriteString("| `--tls` | Enable tlsx TLS info collection |\n")
	b.WriteString("| `--deep` | Add Amass, DNS word guesses, Alterx permutations, and all Subfinder sources |\n")
	b.WriteString("| `--discovery` | Extra discovery steps: `all-sources`, `amass`, `dnsx-brute`, `alterx` (comma list) |\n")
	b.WriteString("| `--scan-every` | Skip programs whose last completed scan is newer than this (e.g. `48h`) |\n")
	b.WriteString("| `--deep-every` | Re-run extra discovery on a wildcard only after this long (e.g. `336h`) |\n")
	b.WriteString("| `--deep-max-wildcards` | Extra discovery on at most N wildcards per program per run |\n")
	b.WriteString("| `--budget` | Stop starting new programs after this long (e.g. `270m`) |\n")
	b.WriteString("| `--concurrency` | Programs processed in parallel (default 4) |\n")
	b.WriteString("| `--threads` | Concurrent httpx workers (default 100) |\n")
	b.WriteString("| `--limit` | Process at most N programs (0 = all) |\n")
	b.WriteString("| `--silent` | Suppress info logs |\n")
	b.WriteString("| `--verbose` | Debug logs with per-request timing |\n")
	b.WriteString("| `--config` | Path to YAML config |\n\n")

	b.WriteString("## Data\n\n")

	total := 0
	b.WriteString("| Platform | Programs |\n")
	b.WriteString("|----------|---------:|\n")
	for _, p := range platform.AllPlatforms {
		count := len(all[p.Key])
		total += count
		b.WriteString(fmt.Sprintf("| %s | %d |\n", p.Name, count))
	}
	b.WriteString(fmt.Sprintf("| **Total** | **%d** |\n\n", total))

	b.WriteString("Data is kept on the `data` branch, not on `main`. Every file is zstd-compressed (`<name>.zst`), ")
	b.WriteString("and the branch holds a single commit that each CI run replaces, so the repository does not grow with every update.\n\n")
	b.WriteString("```bash\n")
	b.WriteString("# Check out the data branch at results/, where the CLI and scripts expect it\n")
	b.WriteString("make data\n\n")
	b.WriteString("# Read a file\n")
	b.WriteString("zstdcat results/aggregates/wildcards.txt.zst\n")
	b.WriteString("# (intigriti handles are <company>/<program>, one folder deeper)\n")
	b.WriteString("find results/enum -name hostnames.txt.zst -exec zstdgrep -h example.com {} +\n")
	b.WriteString("```\n\n")
	b.WriteString("Layout under `results/` (each file with a `.zst` suffix):\n\n")
	b.WriteString("- `platforms/<platform>.json` — scraped programs and scopes\n")
	b.WriteString("- `aggregates/{domains,wildcards,api,android,ios}.txt` — eligible assets across platforms\n")
	b.WriteString("- `enum/<platform>/<handle>/hostnames.txt` — cumulative candidate hostnames from scope and discovery sources\n")
	b.WriteString("- `enum/<platform>/<handle>/discovery.jsonl` — hostname, source, and input for each discovery\n")
	b.WriteString("- `enum/<platform>/<handle>/alive.jsonl` — httpx output (status, title, tech, IP, ASN)\n")
	b.WriteString("- `enum/<platform>/<handle>/permutations.txt` — Alterx guesses that did not resolve (with `--discovery alterx`)\n")
	b.WriteString("- `enum/<platform>/<handle>/{ports,dns,tls}.jsonl` — naabu / dnsx / tlsx output (with `--ports` / `--dns` / `--tls`)\n")
	b.WriteString("- `enum/<platform>/<handle>/meta.json` — program metadata, first/last seen, last scan times\n")
	b.WriteString("- `enum/<platform>/takeover.jsonl` — possible subdomain takeover drift\n")
	b.WriteString("- `dns/<platform>/<handle>/resolved.txt` — hosts from `hostnames.txt` that resolved at the last `assets dns` run, wildcard answers excluded\n")
	b.WriteString("- `dns/<platform>/<handle>/dns.jsonl` — A / AAAA / CNAME of each resolving host, with a `wildcard` flag\n")
	b.WriteString("- `dns/<platform>/<handle>/meta.json` — snapshot time and counts\n")
	b.WriteString("- `dns/<platform>/<handle>/{partial.jsonl,progress.json}` — work in progress while a large program is checked over several runs\n\n")

	b.WriteString("## Credits & References\n\n")
	b.WriteString("- [arkadiyt/bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) — pioneering bug bounty scope dataset\n")
	b.WriteString("- [Lissy93/bug-bounties](https://github.com/Lissy93/bug-bounties) — independent program directory (`independent` platform, MIT © Alicia Sykes)\n")
	b.WriteString("- [projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) — self-hosted & unscraped program scopes (`independent` platform)\n")
	b.WriteString("- [trickest/inventory](https://github.com/trickest/inventory) — continuous enumeration inspiration\n")
	b.WriteString("- [trickest/resolvers](https://github.com/trickest/resolvers) — curated DNS resolver list\n")
	b.WriteString("- [ProjectDiscovery](https://github.com/projectdiscovery) — subfinder, httpx, naabu, dnsx, tlsx\n\n")

	b.WriteString("## License\n\nMIT License\n")
	return store.WriteIfChanged(path, []byte(b.String()))
}
