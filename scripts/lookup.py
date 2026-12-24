#!/usr/bin/env python3
"""Find which bug bounty program(s) a URL or hostname belongs to.

Reads the data branch checkout at results/ (see `make data`) — plus
private/results/ automatically when present — and matches each input host
against every program's scope rules, using the same scope parsing as
compile_scope.py. For each match it shows the program, its URL, whether the
matched asset pays a bounty, the scope rule that matched, and what the repo's
enumeration knows about the host (discovery sources, httpx status and title).

Examples:
  scripts/lookup.py https://api.example.com/v1/users
  scripts/lookup.py example.com shop.example.co.uk
  cat urls.txt | scripts/lookup.py
  scripts/lookup.py --json api.example.com
  scripts/lookup.py --in-scope api.example.com   # hide programs where it is out of scope
  scripts/lookup.py --enum-fallback www.cms.gov  # fall back to enum/ for paused/redacted programs without live scopes

Paused programs (listed, but not accepting submissions) are matched too and tagged PAUSED.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("compile_scope", os.path.join(HERE, "compile_scope.py"))
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)

ROOT = str(cs.ROOT)


@dataclass
class Rule:
    identifier: str
    type: str
    eligible: bool
    bounty: bool
    severity: str
    pattern: str
    regex: re.Pattern
    path: str  # path part of the identifier, "" when the rule covers the whole host


@dataclass
class Prog:
    root: str
    platform: str
    handle: str
    name: str
    url: str
    offers_bounty: bool
    paused: bool = False  # listed, but not accepting submissions right now
    private: bool = False
    redacted: bool = False
    fallback_bounty: bool = False
    rules: list[Rule] = field(default_factory=list)
    fallback_rules: list[Rule] = field(default_factory=list)
    fallback_hosts: set[str] = field(default_factory=set)
    enum_dir: str = ""


def identifier_path(ident: str) -> str:
    after = ident.split("://", 1)[-1]
    m = re.search(r"[/?#]", after)
    return after[m.start():].strip("*").rstrip("/") if m else ""


def load_programs(
    roots: list[tuple[cs.Path, bool]],
    public_only: bool = False,
    private_only: bool = False,
    enum_fallback: bool = False,
) -> list[Prog]:
    progs = []
    fb_candidates = []
    for root, default_private in roots:
        root_str = str(root)
        for f in cs.data_glob(os.path.join(root_str, "platforms", "*.json")):
            for p in json.loads(cs.read_data(f)):
                is_priv = bool(p.get("private")) or default_private
                if public_only and is_priv:
                    continue
                if private_only and not is_priv:
                    continue
                redacted = cs.has_redacted_web_scopes(p)
                fb_bounty = cs.asset_reward(p, {})
                prog = Prog(
                    root_str,
                    p.get("platform", ""),
                    p.get("handle", ""),
                    p.get("name") or "",
                    p.get("url") or "",
                    bool(p.get("offers_bounty")),
                    bool(p.get("paused")),
                    is_priv,
                    redacted=redacted,
                    fallback_bounty=fb_bounty,
                )
                for sc in p.get("scopes") or []:
                    if sc.get("type") not in cs.WEB_TYPES:
                        continue
                    ident = sc.get("identifier") or ""
                    path = identifier_path(ident)
                    for pat, subs in cs.identifier_tokens(ident):
                        prog.rules.append(Rule(ident, sc.get("type", ""), bool(sc.get("eligible")),
                                               cs.asset_reward(p, sc) if sc.get("eligible") else False,
                                               sc.get("max_severity") or "", pat, cs.pattern_regex(pat, subs), path))
                if prog.rules:
                    progs.append(prog)
                elif enum_fallback and cs.enum_fallback_eligible(prog.paused, prog.redacted, False):
                    fb_candidates.append(prog)
    if fb_candidates:
        fb_targets = [(cs.Path(p.root), p.platform, p.handle) for p in fb_candidates]
        fb_data = cs.load_enum_fallback(fb_targets)
        for prog in fb_candidates:
            fb = fb_data.get((cs.Path(prog.root), f"{prog.platform}/{prog.handle}"))
            if not fb:
                continue
            prog.enum_dir = fb["dir"]
            for w in fb["wildcards"]:
                if w in cs.SHARED_HOSTS:
                    continue
                pat = f"*.{w}"
                prog.fallback_rules.append(Rule(pat, "WILDCARD", True, prog.fallback_bounty, "", pat, cs.pattern_regex(pat, False), ""))
            for h in fb["direct_hosts"]:
                if h in cs.SHARED_HOSTS:
                    continue
                prog.fallback_rules.append(Rule(h, "URL", True, prog.fallback_bounty, "", h, cs.pattern_regex(h, False), ""))
            prog.fallback_hosts = fb["hosts"] - cs.SHARED_HOSTS
            if prog.fallback_rules or prog.fallback_hosts:
                progs.append(prog)
    return progs


def parse_input(raw: str) -> tuple[str, str]:
    """Return (host, path) from a URL or bare hostname."""
    s = raw.strip()
    if "://" not in s:
        s = "//" + s
    u = urlsplit(s)
    host = (u.hostname or "").rstrip(".").lower()
    return host, u.path.rstrip("/")


def path_covers(rule_path: str, path: str) -> bool:
    return not rule_path or path == rule_path or path.startswith(rule_path.rstrip("/") + "/")


def match_program(prog: Prog, host: str, path: str):
    """Return (status, include_rules, exclude_rules, match_source); status is in-scope, out-of-scope, or None."""
    if not prog.rules:
        fb_inc = [r for r in prog.fallback_rules if r.regex.match(host)]
        if fb_inc or host in prog.fallback_hosts:
            return "in-scope", fb_inc, [], "enum_fallback"
        return None, [], [], ""
    inc = [r for r in prog.rules if r.eligible and r.regex.match(host)]
    exc = [r for r in prog.rules if not r.eligible and r.regex.match(host) and path_covers(r.path, path)]
    if path:
        # A path-limited scope (e.g. github.com/org) only covers URLs under that path.
        inc = [r for r in inc if path_covers(r.path, path)]
    if not inc:
        return ("out-of-scope", [], exc, "scope") if exc else (None, [], [], "")
    best_inc = max(cs.specificity(r.pattern) for r in inc)
    if exc and max(cs.specificity(r.pattern) for r in exc) >= best_inc:
        return "out-of-scope", inc, exc, "scope"
    return "in-scope", inc, exc, "scope"


def enum_info(prog: Prog, host: str) -> dict:
    d = prog.enum_dir or os.path.join(prog.root, "enum", prog.platform, prog.handle)
    info = {"enumerated": False, "sources": [], "alive": []}
    if not os.path.isdir(d):
        return info
    if prog.fallback_hosts:
        info["enumerated"] = host in prog.fallback_hosts
    elif cs.data_exists(os.path.join(d, "hostnames.txt")):
        info["enumerated"] = host in cs.read_data(os.path.join(d, "hostnames.txt")).split()
    if cs.data_exists(os.path.join(d, "discovery.jsonl")):
        for line in cs.read_data(os.path.join(d, "discovery.jsonl")).splitlines():
            if f'"host":"{host}"' in line:
                src = json.loads(line).get("source")
                if src and src not in info["sources"]:
                    info["sources"].append(src)
    if cs.data_exists(os.path.join(d, "alive.jsonl")):
        for line in cs.read_data(os.path.join(d, "alive.jsonl")).splitlines():
            if f'"host":"{host}"' in line:
                a = json.loads(line)
                info["alive"].append({k: a.get(k) for k in ("url", "status_code", "title", "webserver", "tech")})
    return info


def lookup(progs: list[Prog], raw: str, in_scope_only: bool) -> dict:
    host, path = parse_input(raw)
    out = {"input": raw, "host": host, "matches": []}
    if not host or not cs.HOST_RE.match(host):
        out["error"] = "not a valid URL or hostname"
        return out
    for prog in progs:
        status, inc, exc, match_source = match_program(prog, host, path)
        if status is None or (status == "out-of-scope" and in_scope_only):
            continue
        if match_source == "enum_fallback":
            bounty = prog.fallback_bounty
            if inc:
                matched_scope = sorted({f"{r.identifier} [enum fallback: meta.json; out-of-scope rules unknown]" for r in inc})
            else:
                matched_scope = ["(known host in hostnames.txt) [enum fallback; out-of-scope rules unknown]"]
        else:
            bounty = status == "in-scope" and any(r.bounty for r in inc)
            matched_scope = sorted({f"{r.identifier} [{r.type}{', ' + r.severity if r.severity else ''}]" for r in inc})
        out["matches"].append({
            "status": status,
            "match_source": match_source,
            "platform": prog.platform,
            "handle": prog.handle,
            "name": prog.name,
            "program_url": prog.url,
            "paused": prog.paused,
            "redacted": prog.redacted,
            "private": prog.private,
            "bounty": bounty,
            "matched_scope": matched_scope,
            "out_of_scope_rules": sorted({r.identifier for r in exc}),
            "enum": enum_info(prog, host),
        })
    # In-scope verified before fallback, open before paused, paying before not.
    out["matches"].sort(key=lambda m: (
        m["status"] != "in-scope",
        m["match_source"] != "scope",
        m["paused"],
        not m["bounty"],
        m["platform"],
        m["handle"],
    ))
    ms = out["matches"]
    out["summary"] = {
        "matches_program": bool(ms),
        "in_scope": any(m["status"] == "in-scope" for m in ms),
        "bounty": any(m["bounty"] for m in ms),
        "in_scope_programs": sum(m["status"] == "in-scope" for m in ms),
        "in_scope_open": any(m["status"] == "in-scope" and m["match_source"] == "scope" and not m["paused"] and not m["redacted"] for m in ms),
        "in_scope_verified": any(m["status"] == "in-scope" and m["match_source"] == "scope" for m in ms),
        "in_scope_fallback": any(m["status"] == "in-scope" and m["match_source"] == "enum_fallback" for m in ms),
        "in_scope_private": any(m["status"] == "in-scope" and m["private"] for m in ms),
        "out_of_scope_programs": sum(m["status"] == "out-of-scope" for m in ms),
    }
    return out


def summary_line(res: dict) -> str:
    s = res["summary"]
    if not s["matches_program"]:
        return "no matching program"
    parts = []
    if s["in_scope"]:
        n = s["in_scope_programs"]
        line = f"IN SCOPE in {n} program{'s' if n > 1 else ''}" + (" (bounty)" if s["bounty"] else " (no bounty)")
        if not s["in_scope_open"]:
            if s.get("in_scope_verified"):
                line += ", but PAUSED (not accepting submissions)"
            elif all(m["paused"] for m in res["matches"] if m["status"] == "in-scope"):
                line += ", PAUSED"
        if s.get("in_scope_fallback") and not s.get("in_scope_verified"):
            line += " (via enum fallback; out-of-scope rules unknown)"
        elif s.get("in_scope_fallback"):
            line += " (includes enum fallback)"
        parts.append(line)
    if s["out_of_scope_programs"]:
        n = s["out_of_scope_programs"]
        parts.append(f"OUT OF SCOPE in {n} program{'s' if n > 1 else ''}")
    return "; ".join(parts)


def print_text(res: dict) -> None:
    head = f"== {res['input']}" + (f"  (host: {res['host']})" if res["host"] and res["host"] != res["input"] else "")
    if res.get("error"):
        print(f"{head}\n   {res['error']}")
        return
    print(f"{head}\n   => {summary_line(res)}")
    for m in res["matches"]:
        if m["status"] == "out-of-scope":
            tag = "OUT OF SCOPE"
        else:
            tag = "IN SCOPE, bounty" if m["bounty"] else "IN SCOPE, no bounty"
        if m["paused"]:
            tag += ", PAUSED"
        if m.get("redacted"):
            tag += ", REDACTED"
        if m["private"]:
            tag += ", PRIVATE"
        if m.get("match_source") == "enum_fallback":
            tag += ", ENUM FALLBACK"
        print(f"   [{tag}] {m['platform']}/{m['handle']} — {m['name']}")
        print(f"     program: {m['program_url']}")
        for s in m["matched_scope"]:
            print(f"     scope:   {s}")
        for s in m["out_of_scope_rules"]:
            print(f"     excluded by: {s}")
        e = m["enum"]
        if e["enumerated"] or e["sources"]:
            print(f"     enum:    known host" + (f" (sources: {', '.join(e['sources'])})" if e["sources"] else ""))
        for a in e["alive"]:
            title = f" \"{a['title']}\"" if a.get("title") else ""
            print(f"     alive:   {a['url']} {a['status_code']}{title}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="*", help="URLs or hostnames (read from stdin when none are given)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per input")
    ap.add_argument("--in-scope", action="store_true", help="hide programs where the host is out of scope")
    ap.add_argument("--enum-fallback", action="store_true",
                    help="for paused/redacted programs with no usable web scopes, fall back to enum/ meta.json "
                         "and hostnames.txt (out-of-scope rules unknown)")
    ap.add_argument("--results-dir", action="append",
                    help="results directory to read (repeatable; default: results/ + private/results/ if present)")
    ap.add_argument("--public-only", action="store_true", help="exclude private programs (private/results/)")
    ap.add_argument("--private-only", action="store_true", help="only include private programs (private/results/)")
    args = ap.parse_args()

    if args.public_only and args.private_only:
        ap.error("--public-only and --private-only cannot be used together")

    roots = cs.resolve_roots(args.results_dir, args.public_only, args.private_only)
    if not roots:
        print(f"no data at {ROOT} (or {cs.PRIVATE_ROOT}); run `make data` first", file=sys.stderr)
        return 2
    inputs = args.inputs or [l for l in (x.strip() for x in sys.stdin) if l and not l.startswith("#")]
    progs = load_programs(roots, args.public_only, args.private_only, enum_fallback=args.enum_fallback)
    for raw in inputs:
        res = lookup(progs, raw, args.in_scope)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print_text(res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
