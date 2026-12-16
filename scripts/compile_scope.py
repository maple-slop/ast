#!/usr/bin/env python3
"""Compile in-scope hostnames from Assets results/ into one flat list.

Sources (truth = this repo + optional private/results/):
  <root>/platforms/*.json          program scopes (URL / WILDCARD / API entries)
  <root>/enum/<plat>/<handle>/hostnames.txt   enumerated subdomains (optional, --enum)
  <root>/dns/<plat>/<handle>/resolved.txt     hosts that resolved at the last `assets dns` run (--resolved)

What it fixes compared to `cat **/hostnames.txt`:
  * drops garbage lines (Bugcrowd redactions "████", prose, IPs, invalid hostnames)
  * keeps an enumerated host only if it matches an in-scope rule of *its own program*
    and is not hit by that program's out-of-scope rules
  * expands scope syntax: (a|b) {a,b} [a | b] [.opt]  comma lists, "and all subdomains"
  * expands regional-TLD wildcards (example.*, *.example.*, example.<country>) using a TLD list
    (optionally DNS-filtered with --resolve)

Output: one item per line, deduplicated, sorted. No protocol / path normalisation.

Examples:
  scripts/compile_scope.py                          # hosts from scope rules + filtered enum
  scripts/compile_scope.py --bounty-only            # only programs/assets that pay
  scripts/compile_scope.py --mode wildcards         # roots for subfinder (example.com from *.example.com)
  scripts/compile_scope.py --mode patterns          # cleaned scope patterns (*.example.com, foo*.bar.com)
  scripts/compile_scope.py --tsv                    # host<TAB>platform/handle<TAB>reward<TAB>source
  scripts/compile_scope.py --platform hackerone --platform intigriti --no-enum
  scripts/compile_scope.py --resolved               # only hosts that resolved (wildcard answers excluded)
"""
from __future__ import annotations

import argparse
import concurrent.futures
import glob
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT = REPO_ROOT / "results"
PRIVATE_ROOT = REPO_ROOT / "private" / "results"
WEB_TYPES = {"URL", "WILDCARD", "API"}


def resolve_roots(
    results_dirs: list[str] | None = None,
    public_only: bool = False,
    private_only: bool = False,
) -> list[tuple[Path, bool]]:
    """Return [(root_path, default_private), ...] for the selected data roots."""
    if results_dirs:
        roots = []
        priv_resolved = PRIVATE_ROOT.resolve()
        for raw in results_dirs:
            p = Path(raw)
            roots.append((p, p.resolve() == priv_resolved))
        return roots
    roots: list[tuple[Path, bool]] = []
    if not private_only and (ROOT / "platforms").is_dir():
        roots.append((ROOT, False))
    if not public_only and (PRIVATE_ROOT / "platforms").is_dir():
        roots.append((PRIVATE_ROOT, True))
    return roots

# Common TLDs used to expand "example.*" style regional wildcards. Override with --tlds FILE.
DEFAULT_TLDS = """
com net org io co ai app dev info biz eu us uk co.uk org.uk de fr it es nl be lu at ch li pl cz sk hu ro bg gr pt ie
dk se no fi is ee lv lt si hr rs ba me mk al ua by ru tr cy mt md ge am az kz uz
ca mx com.mx br com.br ar com.ar cl co com.co pe com.pe uy com.uy ve ec bo py cr pa do gt
au com.au nz co.nz jp co.jp kr co.kr cn com.cn hk com.hk tw com.tw sg com.sg my com.my
th co.th id co.id ph com.ph vn com.vn in co.in pk lk bd
ae sa com.sa qa kw bh om jo lb il co.il eg com.eg ma tn dz ng com.ng ke co.ke za co.za gh
global asia
""".split()

PUBLIC_TLDS = set(DEFAULT_TLDS) | set("""
xyz online site store shop tech cloud live news blog email link click top club vip pro mobi name tv me cc ws
""".split())

# Hosts that appear only because a scope is a path on a shared platform (package pages, stores...)
SHARED_HOSTS = {
    "github.com", "www.github.com", "gitlab.com", "bitbucket.org", "www.npmjs.com", "npmjs.com", "pypi.org",
    "play.google.com", "apps.apple.com", "itunes.apple.com", "chrome.google.com", "chromewebstore.google.com",
    "addons.mozilla.org", "microsoftedge.microsoft.com", "marketplace.atlassian.com", "marketplace.visualstudio.com",
    "hub.docker.com", "registry.hub.docker.com", "rubygems.org", "crates.io", "pkg.go.dev", "www.nuget.org",
    "nuget.org", "packagist.org", "wordpress.org", "apps.shopify.com", "appexchange.salesforce.com",
    "www.figma.com", "huggingface.co", "raw.githubusercontent.com", "gist.github.com",
}

VDP_RE = re.compile(r"\b(vdp|vulnerability disclosure|disclosure program|responsible disclosure)\b", re.I)
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOST_RE = re.compile(rf"^(?:{LABEL}\.)+[a-z][a-z0-9-]*[a-z0-9]$")
# pattern: labels may contain '*' ; last label may be '*' (regional tld)
PAT_RE = re.compile(r"^[a-z0-9_*](?:[a-z0-9_*-]*[a-z0-9_*])?(?:\.[a-z0-9_*](?:[a-z0-9_*-]*[a-z0-9_*])?)+$")
JUNK_CHARS = dict.fromkeys(map(ord, "­​‌‍﻿`\"'"), None)


# ----------------------------------------------------------------------------- data files
# results/ is a checkout of the data branch, where every file is zstd-compressed
# as "<name>.zst". Plain files are read too, for older checkouts.

def _zstd_decompress(data: bytes) -> bytes:
    try:
        from compression import zstd  # Python 3.14+
        return zstd.decompress(data)
    except ImportError:
        pass
    try:
        import zstandard
        return zstandard.ZstdDecompressor().decompressobj().decompress(data)
    except ImportError:
        pass
    return subprocess.run(["zstd", "-dcq"], input=data, capture_output=True, check=True).stdout


def read_data(path: str) -> str:
    """Read a data file by its logical name, preferring the .zst copy."""
    if os.path.exists(path + ".zst"):
        with open(path + ".zst", "rb") as fh:
            return _zstd_decompress(fh.read()).decode("utf-8", errors="replace")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def data_glob(pattern: str) -> list[str]:
    """Logical paths of data files matching pattern, compressed or not."""
    found = {f[:-4] for f in glob.glob(pattern + ".zst", recursive=True)} | set(glob.glob(pattern, recursive=True))
    return sorted(found)


def program_files(base: Path, name: str) -> list[tuple[str, str, str]]:
    """(file, platform, program dir) for each <base>/<platform>/<dir>/<name>. The program dir is usually the
    handle but may be nested: intigriti handles are "<company>/<program>"."""
    out = []
    for f in data_glob(str(base / "*" / "**" / name)):
        rel = Path(f).parent.relative_to(base).parts
        if len(rel) >= 2:
            out.append((f, rel[0], "/".join(rel[1:])))
    return out


def data_exists(path: str) -> bool:
    return os.path.exists(path + ".zst") or os.path.exists(path)


# ----------------------------------------------------------------------------- identifier parsing

def expand_alternations(s: str, limit: int = 4096) -> list[str]:
    """Expand (a|b), {a,b}, [a | b | …] and optional [.x] groups. Unbalanced junk is left as-is."""
    out, todo = [], [s]
    while todo and len(out) < limit:
        cur = todo.pop()
        m = (re.search(r"\(([^()]*\|[^()]*)\)", cur)
             or re.search(r"\{([^{}]*,[^{}]*)\}", cur)
             or re.search(r"\[([^\[\]]*)\]", cur))
        if not m:
            out.append(cur)
            continue
        inner = m.group(1)
        if m.group(0).startswith("("):
            opts = inner.split("|")
        elif m.group(0).startswith("{"):
            opts = inner.split(",")
        elif "|" in inner:
            opts = inner.split("|")
        elif inner.startswith("."):
            opts = ["", inner]  # analytics[.e2e].example.com
        else:
            opts = ["*"]  # cm.com/[locale]/...  -> placeholder
        for o in opts:
            o = o.strip()
            if o in ("…", "...", ""):
                if not inner.startswith(".") or o != "":
                    continue
            todo.append(cur[: m.start()] + o + cur[m.end():])
    return out


def identifier_tokens(ident: str) -> list[tuple[str, bool]]:
    """Return (pattern, wildcard_subdomains) tuples extracted from a free-form scope identifier.
    pattern is a lowercase host pattern possibly containing '*'. Path-only info is dropped."""
    s = (ident or "").translate(JUNK_CHARS).strip()
    if not s or "█" in s:  # redacted
        return []
    all_subs = bool(re.search(r"\band all (?:of )?(?:its )?subdomains\b|\(\s*all subdomains\s*\)", s, re.I))
    s = re.sub(r"<[^<>]*(?:country|tld|locale|region)[^<>]*>", "*", s, flags=re.I)  # example.<country>
    res = []
    for alt in expand_alternations(s):
        for tok in re.split(r"[,\s;]+|\bAND\b|\bOR\b", alt):
            tok = tok.strip().strip("()[]<>").lower()
            if not tok or "<" in tok or ">" in tok:
                continue  # unresolved placeholders like <bugcrowd-name>
            if "://" in tok:
                tok = tok.split("://", 1)[1]
            elif tok.startswith("//"):
                tok = tok[2:]
            tok = re.split(r"[/?#]", tok, maxsplit=1)[0]
            if "@" in tok:
                tok = tok.rsplit("@", 1)[1]
            tok = re.sub(r":(\d+|\*)$", "", tok).strip(".")
            if not tok or "." not in tok:
                continue
            try:
                ipaddress.ip_network(tok, strict=False)
                continue  # IPs / CIDRs are not hostnames
            except ValueError:
                pass
            try:
                tok = tok.encode("idna").decode() if not tok.isascii() and "*" not in tok else tok
            except UnicodeError:
                continue
            if not PAT_RE.match(tok):
                continue
            concrete = [l for l in tok.split(".") if "*" not in l]
            if not concrete:
                continue  # "*.*"
            if tok.startswith("*.") and tok.count(".") == 1 and (tok[2:] in PUBLIC_TLDS or len(tok[2:]) <= 2):
                continue  # "*.com" is too broad; brand TLDs like "*.abb" / "*.dhl" are kept
            if tok.split(".")[-1].isdigit():
                continue
            res.append((tok, all_subs))
    return res


# ----------------------------------------------------------------------------- reward logic

SCRAPER_FIX_DATE = "2026-12-15"


def asset_reward(prog: dict, scope: dict) -> bool:
    if scope.get("eligible_for_bounty") is not None:
        return bool(scope["eligible_for_bounty"])
    plat = prog.get("platform")
    sev = (scope.get("max_severity") or "").strip().lower()
    # Data scraped before the scraper fixes of 2026-12-15 has wrong offers_bounty on two platforms;
    # re-scraped data is trusted as-is.
    stale = (prog.get("fetched_at") or "") < SCRAPER_FIX_DATE
    if plat == "bugcrowd" and stale:
        # old bugcrowd scraper read `maxRewards` (absent; the API sends `rewardSummary`), so offers_bounty
        # was always false. Programs come from the category=bug_bounty listing: assume bounty unless named VDP.
        return not VDP_RE.search(prog.get("name") or "")
    if plat == "yeswehack" and stale and not prog.get("offers_bounty"):
        # old yeswehack scraper used `!vdp && bounty_reward_min > 0`, marking paying programs with min
        # reward 0 (Doctolib, Kiteworks, ATG, Dana, Pine Labs, ...) as non-paying. Fall back to the name.
        name = prog.get("name") or ""
        return bool(re.search(r"\bbounty\b", name, re.I)) and not VDP_RE.search(name)
    if not prog.get("offers_bounty"):
        return False
    if sev == "no bounty" or (plat in ("hackerone", "hackenproof") and sev == "none"):
        return False
    return True


# ----------------------------------------------------------------------------- matching

def pattern_regex(pat: str, subdomains: bool) -> re.Pattern:
    """Compile a host pattern. Leading '*.' matches any depth (and the apex); inner '*' matches within
    one label; a final '*' label matches a TLD (incl. two-part ones like co.uk)."""
    labels = pat.split(".")
    lead = labels[0] == "*" and len(labels) > 1
    if lead:
        labels = labels[1:]
    parts = []
    for i, l in enumerate(labels):
        if l == "*" and i == len(labels) - 1:
            parts.append(r"[a-z0-9-]+(?:\.[a-z]{2,3})?")
        else:
            parts.append(re.escape(l).replace(r"\*", r"[a-z0-9_-]*"))
    body = r"\.".join(parts)
    prefix = r"(?:[a-z0-9_-]+\.)*" if (lead or subdomains) else ""
    return re.compile(f"^{prefix}{body}$")


class Program:
    __slots__ = ("root", "key", "name", "private", "incl", "excl")

    def __init__(self, root: Path, key: str, name: str, private: bool = False):
        self.root, self.key, self.name, self.private = root, key, name, private
        self.incl = []  # (pattern, subdomains, regex, bounty, path_only)
        self.excl = []  # (pattern, regex)

    def excluded(self, host: str) -> bool:
        return not self.match(host) and any(rx.match(host) for _, rx in self.excl)

    def match(self, host: str):
        """Matching include rules, unless an at-least-as-specific out-of-scope rule also matches."""
        inc = [r for r in self.incl if r[2].match(host)]
        if not inc:
            return []
        exs = [specificity(p) for p, rx in self.excl if rx.match(host)]
        if exs and max(exs) >= max(specificity(r[0]) for r in inc):
            return []
        return inc


def specificity(pat: str) -> tuple[int, int, int]:
    """Exact host > glob; then more concrete labels; then longer literal text."""
    labels = pat.split(".")
    return ("*" not in pat, sum("*" not in l for l in labels), len(pat.replace("*", "")))


def load_programs(
    platforms: set[str] | None,
    include_paused: bool = False,
    roots: list[tuple[Path, bool]] | None = None,
    public_only: bool = False,
    private_only: bool = False,
) -> list[Program]:
    if roots is None:
        roots = resolve_roots(public_only=public_only, private_only=private_only)
    progs = []
    for root, default_private in roots:
        for f in data_glob(str(root / "platforms" / "*.json")):
            for p in json.loads(read_data(f)):
                if platforms and p.get("platform") not in platforms:
                    continue
                if p.get("paused") and not include_paused:
                    continue  # not accepting submissions
                is_priv = bool(p.get("private")) or default_private
                if public_only and is_priv:
                    continue
                if private_only and not is_priv:
                    continue
                pr = Program(root, f"{p['platform']}/{p['handle']}", p.get("name") or "", private=is_priv)
                for sc in p.get("scopes") or []:
                    if sc.get("type") not in WEB_TYPES:
                        continue
                    ident = sc.get("identifier") or ""
                    after = ident.split("://", 1)[-1]
                    path = re.split(r"[/?#]", after, maxsplit=1)[1] if re.search(r"[/?#]", after) else ""
                    path_only = path.strip("*/") != ""
                    for pat, subs in identifier_tokens(ident):
                        rx = pattern_regex(pat, subs)
                        if sc.get("eligible"):
                            pr.incl.append((pat, subs, rx, asset_reward(p, sc), path_only))
                        elif not path_only:  # excluding a path doesn't exclude the host
                            pr.excl.append((pat, rx))
                progs.append(pr)
    return progs


# ----------------------------------------------------------------------------- main

def load_tlds(path: str | None) -> list[str]:
    if not path:
        return DEFAULT_TLDS
    return [l.strip().lower().lstrip(".") for l in open(path) if l.strip() and not l.startswith("#")]


def load_resolved(roots: list[tuple[Path, bool]] | None = None) -> tuple[set[str], set[str]]:
    """Hosts in any <root>/dns/<plat>/<dir>/resolved.txt, and the programs that have a snapshot."""
    if roots is None:
        roots = resolve_roots()
    live, progs = set(), set()
    for root, _ in roots:
        for f, plat, handle in program_files(root / "dns", "resolved.txt"):
            meta = root / "enum" / plat / handle / "meta.json"
            if data_exists(str(meta)):
                handle = json.loads(read_data(str(meta))).get("handle", handle)
            progs.add(f"{plat}/{handle}")
            live.update(l.strip() for l in read_data(f).splitlines() if l.strip())
    return live, progs


def resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["hosts", "wildcards", "patterns"], default="hosts",
                    help="hosts: concrete hostnames (default); wildcards: roots of *.x rules for subdomain "
                         "enumeration; patterns: cleaned scope patterns")
    ap.add_argument("--bounty-only", action="store_true", help="only assets that pay a reward")
    ap.add_argument("--platform", action="append", help="restrict to platform(s); repeatable")
    ap.add_argument("--include-paused", action="store_true",
                    help="include programs that are paused (listed, but not accepting submissions)")
    ap.add_argument("--no-enum", action="store_true", help="don't add hosts from results/enum/*/hostnames.txt")
    ap.add_argument("--keep-shared", action="store_true",
                    help="keep shared-platform hosts (github.com, npmjs.com, app stores…) from path-only scopes")
    ap.add_argument("--tlds", help="file with TLDs (one per line) to expand regional wildcards like example.*")
    ap.add_argument("--no-tld-expand", action="store_true", help="don't expand example.* into example.<tld>")
    ap.add_argument("--resolve", action="store_true", help="drop TLD-expanded hosts that don't resolve (DNS)")
    ap.add_argument("--resolved", action="store_true",
                    help="keep only hosts in results/dns/<platform>/<handle>/resolved.txt: they resolved at the last DNS snapshot "
                         "and their answer is not the zone's wildcard answer (TLD-expanded hosts: use --resolve)")
    ap.add_argument("--results-dir", action="append",
                    help="results directory to read (repeatable; default: results/ + private/results/ if present)")
    ap.add_argument("--public-only", action="store_true", help="exclude private programs (private/results/)")
    ap.add_argument("--private-only", action="store_true", help="only include private programs (private/results/)")
    ap.add_argument("--tsv", action="store_true", help="host<TAB>programs<TAB>bounty<TAB>source")
    args = ap.parse_args()

    if args.public_only and args.private_only:
        ap.error("--public-only and --private-only cannot be used together")

    roots = resolve_roots(args.results_dir, args.public_only, args.private_only)
    progs = load_programs(
        set(args.platform) if args.platform else None,
        args.include_paused,
        roots=roots,
        public_only=args.public_only,
        private_only=args.private_only,
    )
    bykey = {(p.root, p.key): p for p in progs}
    tlds = load_tlds(args.tlds)
    out: dict[str, dict] = {}  # item -> {progs:set, bounty:bool, src:set}

    def add(item, prog, bounty, src):
        if args.bounty_only and not bounty:
            return
        e = out.setdefault(item, {"progs": set(), "bounty": False, "src": set()})
        e["progs"].add(prog.key)
        e["bounty"] |= bounty
        e["src"].add(src)

    tld_expanded = set()
    for pr in progs:
        for pat, subs, rx, bounty, path_only in pr.incl:
            if args.mode == "patterns":
                add(("*." + pat) if subs and not pat.startswith("*.") else pat, pr, bounty, "scope")
                continue
            labels = pat.split(".")
            regional = labels[-1] == "*"
            bases = [pat]
            if regional:
                if args.no_tld_expand:
                    continue
                bases = [".".join(labels[:-1] + [t]) for t in tlds]
            for b in bases:
                bl = b.split(".")
                if args.mode == "wildcards":
                    if bl[0] == "*" and "*" not in ".".join(bl[1:]):
                        root = ".".join(bl[1:])
                    elif subs and "*" not in b:
                        root = b
                    else:
                        continue
                    if HOST_RE.match(root) and not pr.excluded(root):
                        add(root, pr, bounty, "scope")
                    continue
                # hosts mode: concrete host, or apex of *.x
                host = ".".join(bl[1:]) if bl[0] == "*" else b
                if "*" in host or not HOST_RE.match(host) or pr.excluded(host):
                    continue
                if path_only and host in SHARED_HOSTS and not args.keep_shared:
                    continue
                add(host, pr, bounty, "scope")
                if regional:
                    tld_expanded.add(host)

    if args.mode == "hosts" and not args.no_enum:
        for root, _ in roots:
            for f, plat, handle in program_files(root / "enum", "hostnames.txt"):
                d = os.path.dirname(f)
                meta = os.path.join(d, "meta.json")
                if data_exists(meta):
                    handle = json.loads(read_data(meta)).get("handle", handle)
                pr = bykey.get((root, f"{plat}/{handle}"))
                if pr is None:
                    continue  # program filtered out or no longer listed
                for line in read_data(f).splitlines():
                    h = line.strip().lower().rstrip(".")
                    if not HOST_RE.match(h):
                        continue
                    rules = pr.match(h)
                    rules = [r for r in rules if not (r[4] and h in SHARED_HOSTS and not args.keep_shared)]
                    if rules:
                        add(h, pr, any(r[3] for r in rules), "enum")

    if args.resolved and args.mode == "hosts":
        live, snapshots = load_resolved(roots)
        missing = sorted({k for e in out.values() for k in e["progs"]} - snapshots)
        if missing:
            print(f"[compile_scope] --resolved: {len(missing)} programs have no DNS snapshot yet; "
                  f"their hosts are kept only if another program's snapshot has them", file=sys.stderr)
        for h in [h for h in out if h not in live and h not in tld_expanded]:
            del out[h]

    if args.resolve and tld_expanded:
        cand = [h for h in tld_expanded if h in out and out[h]["src"] == {"scope"}]
        with concurrent.futures.ThreadPoolExecutor(64) as ex:
            for h, ok in zip(cand, ex.map(resolves, cand)):
                if not ok:
                    del out[h]

    try:
        for item in sorted(out):
            if args.tsv:
                e = out[item]
                print(f"{item}\t{','.join(sorted(e['progs']))}\t{'yes' if e['bounty'] else 'no'}\t{','.join(sorted(e['src']))}")
            else:
                print(item)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    print(f"[compile_scope] {len(out)} items ({args.mode})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
