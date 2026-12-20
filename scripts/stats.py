#!/usr/bin/env python3
"""Show completeness and freshness stats of public Assets results/ by platform.

Reads results/ (see `make data`) and reports:
  1. Coverage of currently open web programs (enum + completed scan + DNS + freshness)
  2. Inventory totals across all retained enum/ and dns/ directories
  3. Any missing enum/DNS programs and in-progress partial DNS snapshots

Examples:
  scripts/stats.py
  scripts/stats.py --platform hackerone --platform bugcrowd
  scripts/stats.py --verbose      # list every missing handle
  scripts/stats.py --json
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("compile_scope", os.path.join(HERE, "compile_scope.py"))
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)

DEFAULT_PLATFORMS = ["hackerone", "bugcrowd", "intigriti", "yeswehack", "hackenproof", "independent"]


def count_nonempty_lines(path: Path) -> int:
    if not cs.data_exists(str(path)):
        return 0
    return sum(1 for l in cs.read_data(str(path)).splitlines() if l.strip())


def git_rev(root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        return out
    except Exception:
        return ""


def collect(root: Path, platforms: list[str]) -> dict:
    enum_meta_all = cs.program_files(root / "enum", "meta.json")
    dns_meta_all = cs.program_files(root / "dns", "meta.json")
    dns_part_all = cs.program_files(root / "dns", "progress.json")

    rows = []
    partial_list = []

    for plat in platforms:
        pfile = root / "platforms" / f"{plat}.json"
        progs = json.loads(cs.read_data(str(pfile))) if cs.data_exists(str(pfile)) else []
        total_p = len(progs)
        open_p = sum(1 for p in progs if not p.get("paused"))

        open_web: list[str] = []
        for p in progs:
            if p.get("paused"):
                continue
            has_web = any(
                sc.get("eligible") and sc.get("type") in cs.WEB_TYPES and cs.identifier_tokens(sc.get("identifier") or "")
                for sc in (p.get("scopes") or [])
            )
            if has_web:
                open_web.append(p["handle"])

        have_enum = open_scanned = have_dns = 0
        missing_enum: list[str] = []
        missing_dns_only: list[str] = []
        scan_dates: list[str] = []
        dns_dates: list[str] = []

        for h in open_web:
            em = root / "enum" / plat / h / "meta.json"
            dm = root / "dns" / plat / h / "meta.json"
            has_e = cs.data_exists(str(em))
            has_d = cs.data_exists(str(dm))
            if has_e:
                have_enum += 1
                m = json.loads(cs.read_data(str(em)))
                if m.get("last_scan"):
                    open_scanned += 1
                    scan_dates.append(m["last_scan"][:10])
            else:
                missing_enum.append(h)
            if has_d:
                have_dns += 1
                d = json.loads(cs.read_data(str(dm)))
                if d.get("checked_at"):
                    dns_dates.append(d["checked_at"][:10])
            elif has_e:
                missing_dns_only.append(h)

        enum_dirs = [(f, h) for f, pl, h in enum_meta_all if pl == plat]
        total_hosts = total_alive = 0
        for mf, _ in enum_dirs:
            d = Path(mf).parent
            total_hosts += count_nonempty_lines(d / "hostnames.txt")
            total_alive += count_nonempty_lines(d / "alive.jsonl")

        dns_done_files = [(f, h) for f, pl, h in dns_meta_all if pl == plat]
        dns_part_files = [(f, h) for f, pl, h in dns_part_all if pl == plat]
        total_res = total_wild = 0
        for mf, _ in dns_done_files:
            dmeta = json.loads(cs.read_data(mf))
            total_res += dmeta.get("resolved", 0)
            total_wild += dmeta.get("wildcard", 0)
        for pf, h in dns_part_files:
            pmeta = json.loads(cs.read_data(pf))
            partial_list.append({
                "platform": plat,
                "handle": h,
                "started_at": pmeta.get("started_at", ""),
                "cursor": pmeta.get("cursor", ""),
            })

        takeovers = count_nonempty_lines(root / "enum" / plat / "takeover.jsonl")

        rows.append({
            "platform": plat,
            "programs": total_p,
            "open": open_p,
            "open_web": len(open_web),
            "have_enum": have_enum,
            "open_scanned": open_scanned,
            "have_dns": have_dns,
            "missing_enum": sorted(missing_enum),
            "missing_dns_only": sorted(missing_dns_only),
            "oldest_scan": min(scan_dates) if scan_dates else None,
            "oldest_dns": min(dns_dates) if dns_dates else None,
            "enum_dirs": len(enum_dirs),
            "hosts": total_hosts,
            "alive": total_alive,
            "dns_done": len(dns_done_files),
            "dns_partial": len(dns_part_files),
            "resolved": total_res,
            "wildcard": total_wild,
            "non_wildcard": max(0, total_res - total_wild),
            "takeovers": takeovers,
        })

    def s(key: str) -> int:
        return sum(r[key] for r in rows)

    totals = {
        "programs": s("programs"),
        "open": s("open"),
        "open_web": s("open_web"),
        "have_enum": s("have_enum"),
        "open_scanned": s("open_scanned"),
        "have_dns": s("have_dns"),
        "missing_enum": sum(len(r["missing_enum"]) for r in rows),
        "missing_dns": sum(len(r["missing_enum"]) + len(r["missing_dns_only"]) for r in rows),
        "oldest_scan": min((r["oldest_scan"] for r in rows if r["oldest_scan"]), default=None),
        "oldest_dns": min((r["oldest_dns"] for r in rows if r["oldest_dns"]), default=None),
        "enum_dirs": s("enum_dirs"),
        "hosts": s("hosts"),
        "alive": s("alive"),
        "dns_done": s("dns_done"),
        "dns_partial": s("dns_partial"),
        "resolved": s("resolved"),
        "wildcard": s("wildcard"),
        "non_wildcard": s("non_wildcard"),
        "takeovers": s("takeovers"),
    }

    return {
        "results_dir": str(root),
        "data_commit": git_rev(root),
        "platforms": rows,
        "totals": totals,
        "partial_dns": partial_list,
    }


def pct(n: int, d: int) -> str:
    return f"{(100.0 * n / d):5.1f}%" if d else "   - "


def print_report(data: dict, verbose: bool) -> None:
    rev = f" (data {data['data_commit']})" if data["data_commit"] else ""
    print(f"Public data completeness: {data['results_dir']}{rev}\n")

    print("Open Web Program Coverage:")
    hdr1 = f"  {'Platform':<12} {'Progs':>5} {'Open':>5} {'Web':>5} {'Enum':>6} {'Enum%':>6} {'Scan':>5} {'DNS':>5} {'DNS%':>6} {'MissE':>5} {'MissD':>5} {'OldScan':>10} {'OldDNS':>10}"
    print(hdr1)
    print("  " + "-" * (len(hdr1) - 2))
    for r in data["platforms"]:
        miss_e = len(r["missing_enum"])
        miss_d = miss_e + len(r["missing_dns_only"])
        print(
            f"  {r['platform']:<12} {r['programs']:>5} {r['open']:>5} {r['open_web']:>5} "
            f"{r['have_enum']:>6} {pct(r['have_enum'], r['open_web'])} {r['open_scanned']:>5} "
            f"{r['have_dns']:>5} {pct(r['have_dns'], r['open_web'])} "
            f"{miss_e:>5} {miss_d:>5} {r['oldest_scan'] or '-':>10} {r['oldest_dns'] or '-':>10}"
        )
    t = data["totals"]
    print("  " + "-" * (len(hdr1) - 2))
    print(
        f"  {'TOTAL':<12} {t['programs']:>5} {t['open']:>5} {t['open_web']:>5} "
        f"{t['have_enum']:>6} {pct(t['have_enum'], t['open_web'])} {t['open_scanned']:>5} "
        f"{t['have_dns']:>5} {pct(t['have_dns'], t['open_web'])} "
        f"{t['missing_enum']:>5} {t['missing_dns']:>5} {t['oldest_scan'] or '-':>10} {t['oldest_dns'] or '-':>10}"
    )

    print("\nInventory Totals (All Retained enum/ & dns/ Dirs):")
    hdr2 = f"  {'Platform':<12} {'EnumDirs':>8} {'Hosts':>9} {'Alive':>8} {'DNSDone':>7} {'Part':>4} {'Resolved':>9} {'Wildcard':>9} {'NonWild':>9} {'Takeover':>8}"
    print(hdr2)
    print("  " + "-" * (len(hdr2) - 2))
    for r in data["platforms"]:
        print(
            f"  {r['platform']:<12} {r['enum_dirs']:>8} {r['hosts']:>9} {r['alive']:>8} "
            f"{r['dns_done']:>7} {r['dns_partial']:>4} {r['resolved']:>9} "
            f"{r['wildcard']:>9} {r['non_wildcard']:>9} {r['takeovers']:>8}"
        )
    print("  " + "-" * (len(hdr2) - 2))
    print(
        f"  {'TOTAL':<12} {t['enum_dirs']:>8} {t['hosts']:>9} {t['alive']:>8} "
        f"{t['dns_done']:>7} {t['dns_partial']:>4} {t['resolved']:>9} "
        f"{t['wildcard']:>9} {t['non_wildcard']:>9} {t['takeovers']:>8}"
    )

    limit = None if verbose else 10
    gaps = False
    for r in data["platforms"]:
        if r["missing_enum"]:
            if not gaps:
                print("\nGaps & In-Progress:")
                gaps = True
            shown = r["missing_enum"] if limit is None else r["missing_enum"][:limit]
            more = f" (+{len(r['missing_enum']) - len(shown)} more)" if len(shown) < len(r["missing_enum"]) else ""
            print(f"  missing enum ({r['platform']}, {len(r['missing_enum'])}): {', '.join(shown)}{more}")
        if r["missing_dns_only"]:
            if not gaps:
                print("\nGaps & In-Progress:")
                gaps = True
            shown = r["missing_dns_only"] if limit is None else r["missing_dns_only"][:limit]
            more = f" (+{len(r['missing_dns_only']) - len(shown)} more)" if len(shown) < len(r["missing_dns_only"]) else ""
            print(f"  enum present, missing dns ({r['platform']}, {len(r['missing_dns_only'])}): {', '.join(shown)}{more}")
    for p in data["partial_dns"]:
        if not gaps:
            print("\nGaps & In-Progress:")
            gaps = True
        print(f"  partial dns: {p['platform']}/{p['handle']} (started {p['started_at'][:19]}, cursor={p['cursor']})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", default=str(cs.ROOT), help="results directory (default: results/)")
    ap.add_argument("--platform", action="append", help="restrict to platform(s); repeatable")
    ap.add_argument("--verbose", action="store_true", help="list all missing program handles")
    ap.add_argument("--json", action="store_true", help="output JSON")
    args = ap.parse_args()

    root = Path(args.results_dir)
    if not (root / "platforms").is_dir():
        print(f"no data at {root}; run `make data` first", file=sys.stderr)
        return 2

    platforms = args.platform or DEFAULT_PLATFORMS
    data = collect(root, platforms)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print_report(data, args.verbose)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
