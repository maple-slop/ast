#!/usr/bin/env python3
"""Compile in-scope hostnames from Assets results/ into one flat list.

Sources (truth = this repo + optional private/results/):
  <root>/platforms/*.json          program scopes (URL / WILDCARD / API entries)
  <root>/enum/<plat>/<handle>/hostnames.txt   enumerated subdomains (optional, --enum)
  <root>/dns/<plat>/<handle>/dns.jsonl        DNS snapshot records (A/AAAA/CNAME/wildcard; falls back to resolved.txt)

What it fixes compared to `cat **/hostnames.txt`:
  * drops garbage lines (Bugcrowd redactions "████", prose, IPs, invalid hostnames)
  * keeps an enumerated host only if it matches an in-scope rule of *its own program*
    and is not hit by that program's out-of-scope rules
  * expands scope syntax: (a|b) {a,b} [a | b] [.opt]  comma lists, "and all subdomains"
  * expands regional-TLD wildcards (example.*, *.example.*, example.<country>) using a TLD list
    (optionally DNS-filtered with --resolve)
  * filters enumerated noise by default: IP-mapped/rDNS/nip.io-style hosts, auto-generated UUID/hex
    subdomains, leaked wildcards, private/non-global-IP-only hosts (--keep-private-ip), fixed
    blacklist rules (scripts/scope_blacklist.txt, disable with --no-blacklist), numbered server
    fleets (--max-per-pattern, default 20), and proven HTTP-200 multi-tenant clone clusters from
    alive.jsonl (--max-per-http-cluster, default 10; disable all noise filters with --keep-noise)

Output: one item per line, deduplicated, sorted. No protocol / path normalisation.

Examples:
  scripts/compile_scope.py                          # hosts from scope rules + filtered enum
  scripts/compile_scope.py --bounty-only            # only programs/assets that pay
  scripts/compile_scope.py --mode wildcards         # roots for subfinder (example.com from *.example.com)
  scripts/compile_scope.py --mode patterns          # cleaned scope patterns (*.example.com, foo*.bar.com)
  scripts/compile_scope.py --tsv                    # host<TAB>platform/handle<TAB>reward<TAB>source
  scripts/compile_scope.py --platform hackerone --platform intigriti --no-enum
  scripts/compile_scope.py --resolved               # only hosts that resolved (wildcard answers excluded)
  scripts/compile_scope.py --enum-fallback          # also fall back to enum/ for paused/redacted zero-rule programs
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import fnmatch
import glob
import ipaddress
import itertools
import json
import math
import os
import re
import socket
import subprocess
import sys
from collections.abc import Container, Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT = REPO_ROOT / "results"
PRIVATE_ROOT = REPO_ROOT / "private" / "results"
DEFAULT_BLACKLIST = Path(__file__).resolve().parent / "scope_blacklist.txt"
PRIVATE_BLACKLIST = REPO_ROOT / "private" / "scope_blacklist.txt"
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


def read_data_many(paths: list[str]) -> dict[str, str]:
    """Read many data files concurrently (speeds up zstd subprocess fallback)."""
    if not paths:
        return {}
    workers = min(16, len(paths), max(4, (os.cpu_count() or 4) * 2))
    with concurrent.futures.ThreadPoolExecutor(workers) as ex:
        return dict(zip(paths, ex.map(read_data, paths)))


def iter_data(paths: list[str]) -> Iterator[tuple[str, str]]:
    """Yield (path, text) in order, reading only a few files ahead, so that memory use does not
    grow with the number of files."""
    ahead = max(4, (os.cpu_count() or 4) * 2)
    with concurrent.futures.ThreadPoolExecutor(ahead) as ex:
        pending: collections.deque = collections.deque()
        todo = iter(paths)
        for path in itertools.islice(todo, ahead):
            pending.append((path, ex.submit(read_data, path)))
        while pending:
            path, future = pending.popleft()
            text = future.result()
            del future
            for nxt in itertools.islice(todo, 1):
                pending.append((nxt, ex.submit(read_data, nxt)))
            yield path, text
            del text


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
    __slots__ = ("root", "key", "name", "private", "paused", "redacted", "fallback_bounty", "incl", "excl")

    def __init__(
        self,
        root: Path,
        key: str,
        name: str,
        private: bool = False,
        paused: bool = False,
        redacted: bool = False,
        fallback_bounty: bool = False,
    ):
        self.root, self.key, self.name, self.private = root, key, name, private
        self.paused, self.redacted, self.fallback_bounty = paused, redacted, fallback_bounty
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


def has_redacted_web_scopes(prog: dict) -> bool:
    """True when a program has web scopes and every non-blank web identifier is redacted."""
    web_scopes = [sc for sc in (prog.get("scopes") or []) if sc.get("type") in WEB_TYPES]
    if not web_scopes:
        return False
    has_block = False
    for sc in web_scopes:
        ident = (sc.get("identifier") or "").strip()
        if not ident:
            continue
        if "█" not in ident:
            return False
        has_block = True
    return has_block


def enum_fallback_eligible(paused: bool, redacted: bool, has_rules: bool) -> bool:
    """Whether a zero-rule program qualifies for enum/ fallback (paused or redacted only)."""
    return (paused or redacted) and not has_rules


def _clean_fallback_host(raw: str, strip_wildcard: bool = False) -> str:
    s = (raw or "").strip().lower().rstrip(".")
    if strip_wildcard:
        if s.startswith("*."):
            s = s[2:]
        if s in PUBLIC_TLDS:
            return ""
    if not s or "█" in s or not HOST_RE.match(s):
        return ""
    return s


def load_enum_fallback(
    targets: list[tuple[Path, str, str]],
) -> dict[tuple[Path, str], dict]:
    """Load clean meta.json wildcards/direct_hosts and hostnames.txt sets for target programs.

    targets is a list of (root, platform, handle). Returns {(root, "plat/handle"): {...}}.
    """
    if not targets:
        return {}

    found_dirs: dict[tuple[Path, str], Path] = {}
    missing_by_root: dict[Path, dict[str, str]] = collections.defaultdict(dict)

    for root, plat, handle in targets:
        key = f"{plat}/{handle}"
        d = root / "enum" / plat / handle
        if data_exists(str(d / "meta.json")) or data_exists(str(d / "hostnames.txt")):
            found_dirs[(root, key)] = d
        else:
            missing_by_root[root][key.lower()] = key

    # Case-insensitive directory fallback for nested/differently-cased dirs without decompressing meta.json.
    for root, missing_map in missing_by_root.items():
        if not (root / "enum").is_dir():
            continue
        for name in ("meta.json", "hostnames.txt"):
            for f, plat, rel_handle in program_files(root / "enum", name):
                low = f"{plat}/{rel_handle}".lower()
                if low in missing_map:
                    key = missing_map[low]
                    if (root, key) not in found_dirs:
                        found_dirs[(root, key)] = Path(os.path.dirname(f))

    to_read: list[str] = []
    for d in found_dirs.values():
        for name in ("meta.json", "hostnames.txt"):
            p = str(d / name)
            if data_exists(p):
                to_read.append(p)
    contents = read_data_many(list(set(to_read)))

    result: dict[tuple[Path, str], dict] = {}
    for tk, d in found_dirs.items():
        wildcards: set[str] = set()
        direct_hosts: set[str] = set()
        hosts: set[str] = set()

        mp = str(d / "meta.json")
        if mp in contents:
            try:
                meta = json.loads(contents[mp])
            except (ValueError, TypeError):
                meta = {}
            if not isinstance(meta, dict):
                meta = {}
            for w in meta.get("wildcards") or []:
                cw = _clean_fallback_host(w, strip_wildcard=True)
                if cw:
                    wildcards.add(cw)
            for h in meta.get("direct_hosts") or []:
                ch = _clean_fallback_host(h)
                if ch:
                    direct_hosts.add(ch)

        hp = str(d / "hostnames.txt")
        if hp in contents:
            for line in contents[hp].splitlines():
                ch = _clean_fallback_host(line)
                if ch:
                    hosts.add(ch)

        if wildcards or direct_hosts or hosts:
            result[tk] = {
                "dir": str(d),
                "wildcards": sorted(wildcards),
                "direct_hosts": sorted(direct_hosts),
                "hosts": hosts,
            }
    return result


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
                is_paused = bool(p.get("paused"))
                if is_paused and not include_paused:
                    continue  # not accepting submissions
                is_priv = bool(p.get("private")) or default_private
                if public_only and is_priv:
                    continue
                if private_only and not is_priv:
                    continue
                pr = Program(
                    root,
                    f"{p['platform']}/{p['handle']}",
                    p.get("name") or "",
                    private=is_priv,
                    paused=is_paused,
                    redacted=has_redacted_web_scopes(p),
                    fallback_bounty=asset_reward(p, {}),
                )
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


# ----------------------------------------------------------------------------- noise filtering

# Known IP-reflection / reverse-DNS suffixes (like nip.io).
IP_REFLECTION_SUFFIXES = (
    "nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me", "vcap.me",
    "in-addr.arpa", "ip6.arpa",
)

# Strict rDNS labels where >=2 preceding numeric octet labels (e.g. x.41.54.45.rdns.*)
# always indicate an rDNS zone even when the leftmost label is malformed.
STRICT_RDNS_LABELS = {"rdns", "rev", "ptr", "in-addr", "ip6"}

# Subdomain labels strongly associated with reverse-DNS / dynamic ISP / IP-mapping zones.
RDNS_ZONE_LABELS = STRICT_RDNS_LABELS | {
    "customers", "cust",
    "dhcp", "dyn", "dynamic", "static", "pool", "broadband",
    "dsl", "adsl", "vdsl", "cable", "fiber", "ppp", "dialup",
    "nip", "sslip", "xip",
}

NUM_RE = re.compile(r"\d+")
OCTET_PAIR_RE = re.compile(r"(?<![0-9])(\d{1,3})[-._](\d{1,3})(?![0-9])")
IPV4_4OCT_RE = re.compile(r"(?<![0-9])(\d{1,3})[-._](\d{1,3})[-._](\d{1,3})[-._](\d{1,3})(?![0-9])")
BARE_IPV4_LABEL_RE = re.compile(
    r"^(?:(?:ip|host|static|dyn|dynamic|dhcp|pool|mob|vip|cdn|nat|ppp|dsl|cable|adsl|vdsl|"
    r"cust|client|node|srv|server|mail|smtp|mx|out|ec2|s|c|a|h|r|u)[-_]?)?"
    r"(\d{1,3})[-._](\d{1,3})[-._](\d{1,3})[-._](\d{1,3})$"
)
BARE_2OCT_LABEL_RE = re.compile(
    r"^(?:(?:ip|mail|smtp|mx|out|dhcp|dyn|static|nat|host|node|pool|cust|client|cdma|ppp|"
    r"dsl|pc|mob|vip|rev|rdns|ptr|s|a|c|h)[-_]?)?"
    r"(\d{1,3})[-._](\d{1,3})$"
)
UUID_RE = re.compile(r"(?:^|[-._])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:$|[-._])")
# Bare >=16-char mixed hex label, or delimited >=32-char mixed hex hash (preserves service-prefixed 16-23 char pod/k8s suffixes like alertmanager-<16hex>)
BARE_HEX_LABEL_RE = re.compile(r"^(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{16,}$")
HEX_ID_RE = re.compile(r"(?:^|[-._])(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{32,}(?:$|[-._])")
DIGITS_RE = re.compile(r"\d+")

DEFAULT_MAX_PER_PATTERN = 20
DEFAULT_MAX_PER_HTTP_CLUSTER = 10
HTTP_CLUSTER_MIN_SIZE = 20
HTTP_CLUSTER_MIN_SHARE = 0.40
HTTP_CLUSTER_MIN_CL = 50
WAF_ERROR_TITLE_RE = re.compile(
    r"\b(?:request rejected|access denied|forbidden|blocked|error\s+\d{3}|"
    r"not found|bad request|attention required|just a moment|checking your browser)\b",
    re.I,
)


def parent_zone(host: str) -> str:
    """Return host one label up, or '' if that would be a bare TLD."""
    i = host.find(".")
    if i < 0:
        return ""
    p = host[i + 1:]
    return p if "." in p else ""


def base_zone(host: str) -> str:
    """Return the registrable-ish 2-label (or 3-label for ccSLDs like co.uk) suffix."""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and len(parts[-2]) <= 3 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def subdomain_part(host: str) -> str:
    """Return the labels to the left of base_zone(host), or '' if host is an apex."""
    bz = base_zone(host)
    if host == bz or not host.endswith("." + bz):
        return ""
    return host[: -(len(bz) + 1)]


def is_global_ip(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def has_only_non_global_ips(rec: dict | None) -> bool:
    if not rec:
        return False
    ips = (rec.get("a") or []) + (rec.get("aaaa") or [])
    return bool(ips) and not any(is_global_ip(ip) for ip in ips)


def matches_wildcard_ips(ips: list[str], pool: set[str]) -> bool:
    if not ips or not pool:
        return False
    matched = sum(1 for ip in ips if ip in pool)
    if matched == len(ips):
        return True
    return len(ips) >= 3 and matched >= 2 and matched * 2 >= len(ips)


def is_leaked_wildcard(host: str, rec: dict | None, wc_zones: dict[str, tuple[set[str], set[str]]]) -> bool:
    """Check whether a non-wildcard DNS record matches a known wildcard
    pool/CNAME on its immediate parent zone.

    Does not walk up to ancestor zones: under RFC 4592 an explicit sub-zone
    whose own wildcard probe returned NXDOMAIN is not a wildcard even if it
    shares Cloudflare/CDN edge IPs with a wildcard on an ancestor domain.
    """
    if not rec or not wc_zones:
        return False
    z = parent_zone(host)
    if not z:
        return False
    wc = wc_zones.get(z)
    if wc is None:
        return False
    wc_ips, wc_cnames = wc
    cnames = rec.get("cname") or []
    if cnames and (cnames[0] in wc_cnames or cnames[-1] in wc_cnames):
        return True
    ips_a = rec.get("a") or []
    if ips_a:
        return matches_wildcard_ips(ips_a, wc_ips)
    ips_aaaa = rec.get("aaaa") or []
    if ips_aaaa:
        return matches_wildcard_ips(ips_aaaa, wc_ips)
    return False


def _valid_ipv4_octets(groups: tuple[str, ...]) -> bool:
    return all(0 <= int(g) <= 255 for g in groups)


def ip_mapping_kind(host: str, rec: dict | None) -> str | None:
    """Classify IP-to-domain / rDNS / nip.io-style hosts.

    Returns:
      'exact'  for high-confidence matches (reflection suffix, 4-oct/3-oct/hex/IPv6
               matching resolved IP, or syntactic rDNS IPv4),
      '2oct'   when the subdomain embeds the last 2 octets of its resolved IPv4
               (caller applies zone-cluster or bare-label confirmation),
      None     otherwise.
    """
    for sfx in IP_REFLECTION_SUFFIXES:
        if host == sfx or host.endswith("." + sfx):
            return "exact"

    sub = subdomain_part(host)
    if not sub:
        return None

    nums = [int(x) for x in NUM_RE.findall(sub) if len(x) <= 3]
    pairs: set[tuple[int, int]] | None = None
    has_2oct = False

    if rec:
        for ip in rec.get("a") or ():
            parts = ip.split(".")
            if len(parts) != 4:
                continue
            try:
                a, b, c, d = (int(x) for x in parts)
            except ValueError:
                continue
            # 1. Full 4-octet IPv4 (forward or reversed)
            if len(nums) >= 4:
                for i in range(len(nums) - 3):
                    sl = nums[i : i + 4]
                    if sl == [a, b, c, d] or sl == [d, c, b, a]:
                        return "exact"
            # 2. Zero-padded 12-digit IPv4
            if f"{a:03d}{b:03d}{c:03d}{d:03d}" in sub:
                return "exact"
            # 3. 8-hex IPv4 (forward or reversed), left-bounded against hex
            for hx in (f"{a:02x}{b:02x}{c:02x}{d:02x}", f"{d:02x}{c:02x}{b:02x}{a:02x}"):
                idx = sub.find(hx)
                while idx != -1:
                    if idx == 0 or sub[idx - 1] not in "0123456789abcdef":
                        return "exact"
                    idx = sub.find(hx, idx + 1)
            # 4. Last 3 octets (forward or reversed)
            if len(nums) >= 3:
                for i in range(len(nums) - 2):
                    sl = nums[i : i + 3]
                    if sl == [b, c, d] or sl == [d, c, b]:
                        return "exact"
            # 5. Last 2 octets (forward or reversed) with explicit separator
            if not has_2oct and len(nums) >= 2:
                if pairs is None:
                    pairs = {
                        (int(m.group(1)), int(m.group(2)))
                        for m in OCTET_PAIR_RE.finditer(sub)
                        if int(m.group(1)) <= 255 and int(m.group(2)) <= 255
                    }
                if (c, d) in pairs or (d, c) in pairs:
                    has_2oct = True

        aaaa_list = rec.get("aaaa") or ()
        if aaaa_list and len(sub) >= 16:
            compact = sub.replace("-", "").replace(".", "").replace("_", "")
            if len(compact) >= 16:
                for aaaa in aaaa_list:
                    try:
                        full = ipaddress.IPv6Address(aaaa).exploded.replace(":", "")
                    except ValueError:
                        continue
                    if full in compact or full[-16:] in compact:
                        return "exact"

    # Syntactic fallback (works without dns.jsonl or when an rDNS name resolves to a proxy IP)
    sub_labels = sub.split(".")
    lbl0 = sub_labels[0]
    m_bare = BARE_IPV4_LABEL_RE.match(lbl0)
    if m_bare and _valid_ipv4_octets(m_bare.groups()) and int(m_bare.group(1)) >= 1:
        return "exact"

    if any(l in RDNS_ZONE_LABELS for l in sub_labels):
        for m in IPV4_4OCT_RE.finditer(sub):
            if _valid_ipv4_octets(m.groups()):
                return "exact"
        for i, l in enumerate(sub_labels):
            if l in STRICT_RDNS_LABELS and i >= 2:
                prev2 = sub_labels[i - 2 : i]
                if all(p.isdigit() and int(p) <= 255 for p in prev2):
                    return "exact"

    if has_2oct and not UUID_RE.search(sub) and not HEX_ID_RE.search(sub):
        return "2oct"
    return None


def is_generated_id(host: str) -> bool:
    """True when the subdomain contains a canonical UUID, a bare >=16-char mixed hex label,
    or a delimited >=32-char mixed hex hash."""
    sub = subdomain_part(host)
    if not sub:
        return False
    if UUID_RE.search(sub) or HEX_ID_RE.search(sub):
        return True
    return any(BARE_HEX_LABEL_RE.match(lbl) for lbl in sub.split("."))


def pattern_skeleton(host: str) -> tuple[str, str] | None:
    """Return (parent_zone, digit-normalized leftmost label) if the leftmost label has digits."""
    p = parent_zone(host)
    if not p:
        return None
    lbl0 = host.split(".", 1)[0]
    if not DIGITS_RE.search(lbl0):
        return None
    return p, DIGITS_RE.sub("<N>", lbl0)


def resolve_blacklist_paths(public_only: bool = False) -> list[str]:
    """Return default blacklist file paths that exist on disk."""
    paths: list[str] = []
    if DEFAULT_BLACKLIST.is_file():
        paths.append(str(DEFAULT_BLACKLIST))
    if not public_only and PRIVATE_BLACKLIST.is_file():
        paths.append(str(PRIVATE_BLACKLIST))
    return paths


class ExcludeMatcher:
    """Fast matcher for glob and regex blacklist/exclude rules."""
    __slots__ = ("suffixes", "substrings", "regexes")

    def __init__(self, suffixes: tuple[str, ...], substrings: tuple[str, ...], regexes: list[re.Pattern]):
        self.suffixes = suffixes
        self.substrings = substrings
        self.regexes = regexes

    def __bool__(self) -> bool:
        return bool(self.suffixes or self.substrings or self.regexes)

    def match(self, host: str) -> bool:
        if self.suffixes and host.endswith(self.suffixes):
            return True
        if self.substrings and any(s in host for s in self.substrings):
            return True
        return any(rx.match(host) is not None for rx in self.regexes)


def load_exclude_patterns(paths: list[str] | None) -> ExcludeMatcher:
    """Load glob / re:<regex> patterns from blacklist/exclude files.

    Lines are case-insensitive; blank lines and '#' comments (full-line or inline) are ignored.
    Globs use fnmatch semantics ('*' matches across dots).
    """
    suffixes: list[str] = []
    substrings: list[str] = []
    regex_parts: list[str] = []
    for path in paths or ():
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.lower().startswith("re:"):
                    expr = line[3:].strip()
                    if expr:
                        regex_parts.append(f"(?:\\A(?:{expr})\\Z)")
                    continue
                low = line.lower()
                if low.startswith("*.") and not any(c in low[2:] for c in "*?["):
                    suffixes.append(low[1:])  # ".example.com"
                elif len(low) >= 3 and low.startswith("*") and low.endswith("*") and not any(c in low[1:-1] for c in "*?["):
                    substrings.append(low[1:-1])
                else:
                    regex_parts.append(fnmatch.translate(low))
    # Batch remaining patterns into combined regexes for fast matching over 100k+ hosts.
    batch_size = 50
    regexes = [
        re.compile("|".join(regex_parts[i : i + batch_size]), re.I)
        for i in range(0, len(regex_parts), batch_size)
    ]
    return ExcludeMatcher(tuple(suffixes), tuple(substrings), regexes)


def matches_exclude(host: str, pats: ExcludeMatcher | list[re.Pattern] | None) -> bool:
    if not pats:
        return False
    if isinstance(pats, ExcludeMatcher):
        return pats.match(host)
    return any(rx.match(host) is not None for rx in pats)


def http_clone_fingerprint(rec: dict | None) -> tuple[str, str, tuple[str, ...], int] | None:
    """Return a strict HTTP-200 clone fingerprint, or None if not eligible for clone capping.

    Only HTTP 200 responses with content_length >= 50 and non-WAF/error titles are
    eligible, avoiding false positives on shared WAFs, SSO redirects, and tiny API roots.
    """
    if not rec or rec.get("status_code") != 200:
        return None
    cl = rec.get("content_length") or 0
    if cl < HTTP_CLUSTER_MIN_CL:
        return None
    title = (rec.get("title") or "").strip()
    if title and WAF_ERROR_TITLE_RE.search(title):
        return None
    ws = (rec.get("webserver") or "").strip().lower()
    tech = tuple(sorted(str(t).lower() for t in (rec.get("tech") or ())))
    cl_bucket = round(math.log(cl, 1.05))
    return (title.lower(), ws, tech, cl_bucket)


def filter_hosts(
    out: dict[str, dict],
    dns_records: dict[str, dict] | None = None,
    wc_zones: dict[str, tuple[set[str], set[str]]] | None = None,
    *,
    http_records: dict[str, dict] | None = None,
    keep_noise: bool = False,
    keep_private_ip: bool = False,
    max_per_pattern: int = DEFAULT_MAX_PER_PATTERN,
    max_per_http_cluster: int = DEFAULT_MAX_PER_HTTP_CLUSTER,
    dedup_scope_clones: bool = False,
    blacklist_patterns: ExcludeMatcher | list[re.Pattern] | None = None,
    exclude_patterns: ExcludeMatcher | list[re.Pattern] | None = None,
) -> collections.Counter:
    """Filter compiled hosts in-place and return counts dropped by reason.

    Explicit concrete scope entries ('scope' in entry['src']) are exempt from
    default blacklist and heuristic noise filters (leaked-wildcard, ip-mapped,
    generated-id, pattern-cap, and http-clone-cap unless dedup_scope_clones=True).
    """
    dropped: collections.Counter = collections.Counter()
    dns_records = dns_records or {}
    wc_zones = wc_zones or {}
    http_records = http_records or {}

    if exclude_patterns:
        for h in [h for h in out if matches_exclude(h, exclude_patterns)]:
            del out[h]
            dropped["excluded"] += 1

    if not keep_private_ip and dns_records:
        for h in [h for h in out if has_only_non_global_ips(dns_records.get(h))]:
            del out[h]
            dropped["private-ip"] += 1

    if keep_noise:
        return dropped

    if blacklist_patterns:
        for h in [h for h in out if "scope" not in out[h]["src"] and matches_exclude(h, blacklist_patterns)]:
            del out[h]
            dropped["blacklisted"] += 1

    # 1. Retroactive leaked-wildcard cleanup, exact IP-mapped, and generated-ID checks
    cand_2oct: dict[str, list[str]] = collections.defaultdict(list)
    for h in list(out):
        if "scope" in out[h]["src"]:
            continue
        rec = dns_records.get(h)
        if wc_zones and is_leaked_wildcard(h, rec, wc_zones):
            del out[h]
            dropped["leaked-wildcard"] += 1
            continue
        kind = ip_mapping_kind(h, rec)
        if kind == "exact":
            del out[h]
            dropped["ip-mapped"] += 1
            continue
        if is_generated_id(h):
            del out[h]
            dropped["generated-id"] += 1
            continue
        if kind == "2oct":
            cand_2oct[parent_zone(h)].append(h)

    # 2. Confirm 2-octet partial-IP matches via zone cluster (>=2) or bare/IP-prefixed label
    for z, hosts in cand_2oct.items():
        if len(hosts) >= 2:
            for h in hosts:
                del out[h]
                dropped["ip-mapped"] += 1
        else:
            h = hosts[0]
            if BARE_2OCT_LABEL_RE.match(h.split(".", 1)[0]):
                del out[h]
                dropped["ip-mapped"] += 1

    # 3. Cap numbered server-fleet patterns (e.g. server1000..4114.example.com)
    if max_per_pattern > 0:
        buckets: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
        for h in sorted(out):
            if "scope" in out[h]["src"]:
                continue
            sk = pattern_skeleton(h)
            if sk is not None:
                buckets[sk].append(h)
        for hosts in buckets.values():
            if len(hosts) > max_per_pattern:
                for h in hosts[max_per_pattern:]:
                    del out[h]
                    dropped["pattern-cap"] += 1

    # 4. Cap proven HTTP-200 multi-tenant clone clusters (using alive.jsonl)
    if max_per_http_cluster > 0 and http_records:
        zone_alive: collections.Counter = collections.Counter()
        clusters: dict[tuple[str, tuple[str, str, tuple[str, ...], int]], list[str]] = collections.defaultdict(list)
        for h in sorted(out):
            z = parent_zone(h)
            if not z:
                continue
            rec = http_records.get(h)
            if rec is None:
                continue
            zone_alive[z] += 1
            if not dedup_scope_clones and "scope" in out[h]["src"]:
                continue
            fp = http_clone_fingerprint(rec)
            if fp is not None:
                clusters[(z, fp)].append(h)
        for (z, _), hosts in clusters.items():
            if len(hosts) >= HTTP_CLUSTER_MIN_SIZE and (len(hosts) / max(1, zone_alive[z])) >= HTTP_CLUSTER_MIN_SHARE:
                for h in hosts[max_per_http_cluster:]:
                    del out[h]
                    dropped["http-clone-cap"] += 1

    return dropped


# ----------------------------------------------------------------------------- main

def load_tlds(path: str | None) -> list[str]:
    if not path:
        return DEFAULT_TLDS
    return [l.strip().lower().lstrip(".") for l in open(path) if l.strip() and not l.startswith("#")]


class DnsRecords(dict):
    """host -> {'a': [...], 'aaaa': [...], 'cname': [...]}, or {} for a host from resolved.txt.

    There are millions of hosts, so values are stored as raw JSON lines (b"" for none) and
    decoded by [] and get() only. values() and items() return the raw lines.
    """

    __slots__ = ()

    def __getitem__(self, host: str) -> dict:
        raw = super().__getitem__(host)
        if not raw:
            return {}
        r = json.loads(raw)
        return {k: r.get(k) or [] for k in ("a", "aaaa", "cname")}

    def get(self, host, default=None):
        return self[host] if host in self else default


def load_dns_snapshots(
    roots: list[tuple[Path, bool]] | None = None,
) -> tuple[dict[str, dict], set[str], dict[str, tuple[set[str], set[str]]]]:
    """Read <root>/dns/<plat>/<dir>/dns.jsonl (falling back to resolved.txt).

    Returns:
      records   non-wildcard resolved host -> {'a': [...], 'aaaa': [...], 'cname': [...]}
      progs     set of '<plat>/<handle>' that have a DNS snapshot
      wc_zones  parent zone -> (wildcard_ips, wildcard_cnames) observed in dns.jsonl
    """
    if roots is None:
        roots = resolve_roots()

    jsonl_entries: list[tuple[Path, str, str, str]] = []
    txt_entries: list[tuple[Path, str, str, str]] = []
    meta_paths: list[str] = []
    seen_dirs: set[tuple[Path, str, str]] = set()

    for root, _ in roots:
        for f, plat, handle in program_files(root / "dns", "dns.jsonl"):
            jsonl_entries.append((root, f, plat, handle))
            seen_dirs.add((root, plat, handle))
            meta = str(root / "enum" / plat / handle / "meta.json")
            if data_exists(meta):
                meta_paths.append(meta)
        for f, plat, handle in program_files(root / "dns", "resolved.txt"):
            if (root, plat, handle) in seen_dirs:
                continue
            txt_entries.append((root, f, plat, handle))
            meta = str(root / "enum" / plat / handle / "meta.json")
            if data_exists(meta):
                meta_paths.append(meta)

    metas = read_data_many(list(set(meta_paths)))

    records = DnsRecords()
    progs: set[str] = set()
    wc_zones: dict[str, tuple[set[str], set[str]]] = {}

    def resolved_handle(root: Path, plat: str, handle: str) -> str:
        meta = str(root / "enum" / plat / handle / "meta.json")
        raw = metas.get(meta)
        if raw:
            return json.loads(raw).get("handle", handle)
        return handle

    texts = iter_data([e[1] for e in jsonl_entries])
    for (root, _, plat, handle), (_, text) in zip(jsonl_entries, texts):
        progs.add(f"{plat}/{resolved_handle(root, plat, handle)}")
        for line in text.splitlines():
            if not line:
                continue
            r = json.loads(line)
            h = (r.get("host") or "").strip().lower().rstrip(".")
            if not h:
                continue
            if r.get("wildcard"):
                z = parent_zone(h)
                if z:
                    wc_ips, wc_cnames = wc_zones.setdefault(z, (set(), set()))
                    wc_ips.update(r.get("a") or ())
                    wc_ips.update(r.get("aaaa") or ())
                    cnames = r.get("cname") or ()
                    if cnames:
                        wc_cnames.add(cnames[0])
                        wc_cnames.add(cnames[-1])
            else:
                if h not in records or (r.get("a") and not records[h].get("a")):
                    records[h] = line.encode()

    texts = iter_data([e[1] for e in txt_entries])
    for (root, _, plat, handle), (_, text) in zip(txt_entries, texts):
        progs.add(f"{plat}/{resolved_handle(root, plat, handle)}")
        for line in text.splitlines():
            h = line.strip().lower().rstrip(".")
            if h and h not in records:
                records[h] = b""

    return records, progs, wc_zones


def _http_record_rank(rec: dict) -> tuple[int, int, int]:
    """Prefer HTTP 200 over non-200, https over http, and larger content_length."""
    return (
        1 if rec.get("status_code") == 200 else 0,
        1 if rec.get("_https") else 0,
        rec.get("content_length") or 0,
    )


def load_alive_http(
    roots: list[tuple[Path, bool]],
    needed_progs: set[str],
    dir_to_prog: dict[str, str] | None = None,
    hosts: Container[str] | None = None,
) -> dict[str, dict]:
    """Lazily read <root>/enum/<plat>/<handle>/alive.jsonl for programs in needed_progs.
    With hosts, only the records of those hosts are kept."""
    if not needed_progs:
        return {}

    selected_files: list[str] = []
    unchecked: list[tuple[str, str, str]] = []
    meta_paths: list[str] = []
    for root, _ in roots:
        for f, plat, handle in program_files(root / "enum", "alive.jsonl"):
            d = os.path.dirname(f)
            if dir_to_prog is not None and d in dir_to_prog:
                if dir_to_prog[d] in needed_progs:
                    selected_files.append(f)
                continue
            if f"{plat}/{handle}" in needed_progs:
                selected_files.append(f)
            elif dir_to_prog is None:
                meta = os.path.join(d, "meta.json")
                if data_exists(meta):
                    unchecked.append((f, plat, handle))
                    meta_paths.append(meta)

    if unchecked:
        meta_contents = read_data_many(list(set(meta_paths)))
        for f, plat, handle in unchecked:
            raw_meta = meta_contents.get(os.path.join(os.path.dirname(f), "meta.json"))
            if raw_meta:
                try:
                    handle = json.loads(raw_meta).get("handle", handle)
                except ValueError:
                    pass
            if f"{plat}/{handle}" in needed_progs:
                selected_files.append(f)

    if not selected_files:
        return {}

    records: dict[str, dict] = {}
    for _, text in iter_data(selected_files):
        for line in text.splitlines():
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            h = (r.get("input") or r.get("host") or "").strip().lower().rstrip(".")
            if not h:
                continue
            if "://" in h:
                h = h.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            if hosts is not None and h not in hosts:
                continue
            cand = {
                "status_code": r.get("status_code") or 0,
                "content_length": r.get("content_length") or 0,
                "title": r.get("title") or "",
                "webserver": r.get("webserver") or "",
                "tech": r.get("tech") or [],
                "_https": (r.get("url") or "").startswith("https://"),
            }
            prev = records.get(h)
            if prev is None or _http_record_rank(cand) > _http_record_rank(prev):
                records[h] = cand
    return records


def load_resolved(roots: list[tuple[Path, bool]] | None = None) -> tuple[set[str], set[str]]:
    """Hosts in any <root>/dns/<plat>/<dir>/ (dns.jsonl / resolved.txt), and programs with a snapshot."""
    records, progs, _ = load_dns_snapshots(roots)
    return set(records), progs


def resolves(host: str, require_global: bool = True) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    if not require_global:
        return bool(infos)
    return any(is_global_ip(ai[4][0]) for ai in infos)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["hosts", "wildcards", "patterns"], default="hosts",
                    help="hosts: concrete hostnames (default); wildcards: roots of *.x rules for subdomain "
                         "enumeration; patterns: cleaned scope patterns")
    ap.add_argument("--bounty-only", action="store_true", help="only assets that pay a reward")
    ap.add_argument("--platform", action="append", help="restrict to platform(s); repeatable")
    ap.add_argument("--include-paused", action="store_true",
                    help="include programs that are paused (listed, but not accepting submissions)")
    ap.add_argument("--enum-fallback", action="store_true",
                    help="for paused/redacted programs with no usable web scopes, fall back to enum/ meta.json "
                         "and hostnames.txt (implies --include-paused; out-of-scope rules unavailable)")
    ap.add_argument("--no-enum", action="store_true", help="don't add hosts from results/enum/*/hostnames.txt")
    ap.add_argument("--keep-shared", action="store_true",
                    help="keep shared-platform hosts (github.com, npmjs.com, app stores…) from path-only scopes")
    ap.add_argument("--keep-noise", action="store_true",
                    help="keep IP-mapped/rDNS hosts, auto-generated UUID/hex subdomains, leaked wildcards, default blacklist, and uncapped numbered fleets")
    ap.add_argument("--no-blacklist", action="store_true",
                    help="do not apply the default blacklist file (scripts/scope_blacklist.txt)")
    ap.add_argument("--keep-private-ip", action="store_true",
                    help="keep hosts that resolve only to non-global/private IPs (RFC1918, loopback, CGNAT, link-local)")
    ap.add_argument("--max-per-pattern", type=int, default=DEFAULT_MAX_PER_PATTERN,
                    help=f"cap enumerated numbered server fleets per (zone, template) to N hosts (default: {DEFAULT_MAX_PER_PATTERN}; 0 = unlimited)")
    ap.add_argument("--max-per-http-cluster", type=int, default=DEFAULT_MAX_PER_HTTP_CLUSTER,
                    help=f"cap proven HTTP-200 multi-tenant clone clusters per zone (using alive.jsonl) to N hosts (default: {DEFAULT_MAX_PER_HTTP_CLUSTER}; 0 = unlimited)")
    ap.add_argument("--dedup-scope-clones", action="store_true",
                    help="also apply --max-per-http-cluster to explicit scope URL clones (e.g. large white-label tenant URL lists)")
    ap.add_argument("--exclude-file", action="append",
                    help="extra file with glob or re:<regex> patterns to exclude (one per line, # comments); repeatable")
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
    if args.enum_fallback and args.no_enum:
        ap.error("--enum-fallback and --no-enum cannot be used together")

    roots = resolve_roots(args.results_dir, args.public_only, args.private_only)
    progs = load_programs(
        set(args.platform) if args.platform else None,
        args.include_paused or args.enum_fallback,
        roots=roots,
        public_only=args.public_only,
        private_only=args.private_only,
    )
    bykey = {(p.root, p.key): p for p in progs}
    tlds = load_tlds(args.tlds)
    out: dict[str, dict] = {}  # item -> {progs:frozenset, bounty:bool, src:frozenset}
    # Most items have the same few sets. Sharing them saves hundreds of bytes per item.
    shared_sets: dict[frozenset, frozenset] = {}

    def with_member(old: frozenset, member: str) -> frozenset:
        if member in old:
            return old
        new = old | {member}
        return shared_sets.setdefault(new, new)

    def add(item, prog, bounty, src):
        if args.bounty_only and not bounty:
            return
        e = out.setdefault(item, {"progs": frozenset(), "bounty": False, "src": frozenset()})
        e["progs"] = with_member(e["progs"], prog.key)
        e["bounty"] |= bounty
        e["src"] = with_member(e["src"], src)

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

    dns_records: dict[str, dict] = {}
    wc_zones: dict[str, tuple[set[str], set[str]]] = {}
    snapshots: set[str] = set()
    if args.resolved and args.mode == "hosts":
        dns_records, snapshots, wc_zones = load_dns_snapshots(roots)

    dir_to_prog: dict[str, str] | None = None
    if args.mode == "hosts" and not args.no_enum:
        dir_to_prog = {}
        enum_entries: list[tuple[Path, str, str, str]] = []
        meta_paths: list[str] = []
        for root, _ in roots:
            for f, plat, handle in program_files(root / "enum", "hostnames.txt"):
                enum_entries.append((root, f, plat, handle))
                meta = os.path.join(os.path.dirname(f), "meta.json")
                if data_exists(meta):
                    meta_paths.append(meta)
        metas = read_data_many(list(set(meta_paths)))
        texts = iter_data([e[1] for e in enum_entries])
        for (root, f, plat, handle), (_, text) in zip(enum_entries, texts):
            d = os.path.dirname(f)
            meta = os.path.join(d, "meta.json")
            if meta in metas:
                handle = json.loads(metas[meta]).get("handle", handle)
            pkey = f"{plat}/{handle}"
            dir_to_prog[d] = pkey
            pr = bykey.get((root, pkey))
            if pr is None:
                continue  # program filtered out or no longer listed
            for line in text.splitlines():
                h = line.strip().lower().rstrip(".")
                if args.resolved and h not in dns_records:
                    continue
                if not HOST_RE.match(h):
                    continue
                rules = pr.match(h)
                rules = [r for r in rules if not (r[4] and h in SHARED_HOSTS and not args.keep_shared)]
                if rules:
                    add(h, pr, any(r[3] for r in rules), "enum")

    if args.enum_fallback:
        fb_progs = [
            pr for pr in progs
            if enum_fallback_eligible(pr.paused, pr.redacted, bool(pr.incl or pr.excl))
            and (not args.bounty_only or pr.fallback_bounty)
        ]
        fb_targets = [(pr.root, *pr.key.split("/", 1)) for pr in fb_progs if "/" in pr.key]
        fb_data = load_enum_fallback(fb_targets)
        fb_used = 0
        for pr in fb_progs:
            fb = fb_data.get((pr.root, pr.key))
            if not fb:
                continue
            added = False
            if args.mode == "wildcards":
                for w in fb["wildcards"]:
                    add(w, pr, pr.fallback_bounty, "enum-fallback")
                    added = True
            elif args.mode == "patterns":
                for w in fb["wildcards"]:
                    add("*." + w, pr, pr.fallback_bounty, "enum-fallback")
                    added = True
                for h in fb["direct_hosts"]:
                    add(h, pr, pr.fallback_bounty, "enum-fallback")
                    added = True
            elif args.mode == "hosts":
                for h in set(fb["wildcards"]) | set(fb["direct_hosts"]) | fb["hosts"]:
                    if args.resolved and h not in dns_records:
                        continue
                    if h in SHARED_HOSTS and not args.keep_shared:
                        continue
                    add(h, pr, pr.fallback_bounty, "enum-fallback")
                    added = True
                if added:
                    if dir_to_prog is None:
                        dir_to_prog = {}
                    dir_to_prog[fb["dir"]] = pr.key
            if added:
                fb_used += 1
        if fb_used:
            print(
                f"[compile_scope] --enum-fallback: included {fb_used} paused/redacted program"
                f"{'s' if fb_used != 1 else ''} without live scope rules (out-of-scope rules unavailable)",
                file=sys.stderr,
            )

    if args.resolved and args.mode == "hosts":
        missing = sorted({k for e in out.values() for k in e["progs"]} - snapshots)
        if missing:
            print(f"[compile_scope] --resolved: {len(missing)} programs have no DNS snapshot yet; "
                  f"their hosts are kept only if another program's snapshot has them", file=sys.stderr)
        for h in [h for h in out if h not in dns_records and h not in tld_expanded]:
            del out[h]

    dropped: collections.Counter = collections.Counter()
    if args.mode == "hosts":
        bl_pats = [] if (args.no_blacklist or args.keep_noise) else load_exclude_patterns(resolve_blacklist_paths(args.public_only))
        excl_pats = load_exclude_patterns(args.exclude_file)
        max_http = max(0, args.max_per_http_cluster)
        http_records: dict[str, dict] = {}
        if not args.keep_noise and max_http > 0:
            zone_counts: collections.Counter = collections.Counter()
            for h, e in out.items():
                if args.dedup_scope_clones or "scope" not in e["src"]:
                    z = parent_zone(h)
                    if z:
                        zone_counts[z] += 1
            big_zones = {z for z, c in zone_counts.items() if c >= HTTP_CLUSTER_MIN_SIZE}
            if big_zones:
                needed_progs = {k for h, e in out.items() if parent_zone(h) in big_zones for k in e["progs"]}
                http_records = load_alive_http(roots, needed_progs, dir_to_prog=dir_to_prog, hosts=out)
        dropped = filter_hosts(
            out,
            dns_records=dns_records,
            wc_zones=wc_zones,
            http_records=http_records,
            keep_noise=args.keep_noise,
            keep_private_ip=args.keep_private_ip,
            max_per_pattern=max(0, args.max_per_pattern),
            max_per_http_cluster=max_http,
            dedup_scope_clones=args.dedup_scope_clones,
            blacklist_patterns=bl_pats,
            exclude_patterns=excl_pats,
        )

    if args.resolve and tld_expanded:
        cand = [h for h in tld_expanded if h in out and out[h]["src"] == {"scope"}]
        req_global = not args.keep_private_ip
        with concurrent.futures.ThreadPoolExecutor(64) as ex:
            for h, ok in zip(cand, ex.map(lambda host: resolves(host, require_global=req_global), cand)):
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
    summary = f"[compile_scope] {len(out)} items ({args.mode})"
    if dropped:
        parts = ", ".join(f"{dropped[k]} {k}" for k in sorted(dropped))
        summary += f" [dropped: {parts}]"
    print(summary, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
