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
    rules: list[Rule] = field(default_factory=list)


def identifier_path(ident: str) -> str:
    after = ident.split("://", 1)[-1]
    m = re.search(r"[/?#]", after)
    return after[m.start():].strip("*").rstrip("/") if m else ""


def load_programs(
    roots: list[tuple[cs.Path, bool]],
    public_only: bool = False,
    private_only: bool = False,
) -> list[Prog]:
    progs = []
    for root, default_private in roots:
        root_str = str(root)
        for f in cs.data_glob(os.path.join(root_str, "platforms", "*.json")):
            for p in json.loads(cs.read_data(f)):
                is_priv = bool(p.get("private")) or default_private
                if public_only and is_priv:
                    continue
                if private_only and not is_priv:
                    continue
                prog = Prog(root_str, p.get("platform", ""), p.get("handle", ""), p.get("name") or "", p.get("url") or "",
                            bool(p.get("offers_bounty")), bool(p.get("paused")), is_priv)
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
    """Return (status, include_rules, exclude_rules); status is in-scope, out-of-scope, or None."""
    inc = [r for r in prog.rules if r.eligible and r.regex.match(host)]
    exc = [r for r in prog.rules if not r.eligible and r.regex.match(host) and path_covers(r.path, path)]
    if path:
        # A path-limited scope (e.g. github.com/org) only covers URLs under that path.
        inc = [r for r in inc if path_covers(r.path, path)]
    if not inc:
        return ("out-of-scope", [], exc) if exc else (None, [], [])
    best_inc = max(cs.specificity(r.pattern) for r in inc)
    if exc and max(cs.specificity(r.pattern) for r in exc) >= best_inc:
        return "out-of-scope", inc, exc
    return "in-scope", inc, exc


def enum_info(prog: Prog, host: str) -> dict:
    d = os.path.join(prog.root, "enum", prog.platform, prog.handle)
    info = {"enumerated": False, "sources": [], "alive": []}
    if not os.path.isdir(d):
        return info
    if cs.data_exists(os.path.join(d, "hostnames.txt")):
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
        status, inc, exc = match_program(prog, host, path)
        if status is None or (status == "out-of-scope" and in_scope_only):
            continue
        out["matches"].append({
            "status": status,
            "platform": prog.platform,
            "handle": prog.handle,
            "name": prog.name,
            "program_url": prog.url,
            "paused": prog.paused,
            "private": prog.private,
            "bounty": status == "in-scope" and any(r.bounty for r in inc),
            "matched_scope": sorted({f"{r.identifier} [{r.type}{', ' + r.severity if r.severity else ''}]" for r in inc}),
            "out_of_scope_rules": sorted({r.identifier for r in exc}),
            "enum": enum_info(prog, host),
        })
    # In-scope programs first, open before paused, paying before not.
    out["matches"].sort(key=lambda m: (m["status"] != "in-scope", m["paused"], not m["bounty"], m["platform"], m["handle"]))
    ms = out["matches"]
    out["summary"] = {
        "matches_program": bool(ms),
        "in_scope": any(m["status"] == "in-scope" for m in ms),
        "bounty": any(m["bounty"] for m in ms),
        "in_scope_programs": sum(m["status"] == "in-scope" for m in ms),
        "in_scope_open": any(m["status"] == "in-scope" and not m["paused"] for m in ms),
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
        parts.append(f"IN SCOPE in {n} program{'s' if n > 1 else ''}" + (" (bounty)" if s["bounty"] else " (no bounty)")
                     + ("" if s["in_scope_open"] else ", but PAUSED (not accepting submissions)"))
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
        if m["private"]:
            tag += ", PRIVATE"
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
    progs = load_programs(roots, args.public_only, args.private_only)
    for raw in inputs:
        res = lookup(progs, raw, args.in_scope)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print_text(res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
