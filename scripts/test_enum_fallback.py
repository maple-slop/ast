#!/usr/bin/env python3
"""Unit tests for --enum-fallback in scripts/compile_scope.py and scripts/lookup.py."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))
import compile_scope as cs
import lookup as lk


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _write_text(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_fixture(root: Path) -> None:
    """Create a minimal results/ tree exercising every fallback case."""
    bugcrowd = [
        # 1. Redacted with intact meta.json + hostnames.txt (cms-bbpublic case)
        {
            "platform": "bugcrowd",
            "handle": "cms-redacted",
            "name": "CMS Redacted",
            "url": "https://bugcrowd.com/engagements/cms-redacted",
            "offers_bounty": True,
            "paused": False,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "████████████", "type": "URL", "eligible": True},
                {"identifier": "██████████████", "type": "URL", "eligible": False},
            ],
        },
        # 2. Redacted with wiped meta.json, intact hostnames.txt (cisconetworking case)
        {
            "platform": "bugcrowd",
            "handle": "wiped-meta",
            "name": "Wiped Meta",
            "url": "https://bugcrowd.com/engagements/wiped-meta",
            "offers_bounty": True,
            "paused": False,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "████████", "type": "URL", "eligible": True},
            ],
        },
        # 3. Non-bounty redacted program
        {
            "platform": "bugcrowd",
            "handle": "vdp-redacted",
            "name": "VDP Redacted",
            "url": "https://bugcrowd.com/engagements/vdp-redacted",
            "offers_bounty": False,
            "paused": False,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "████████", "type": "URL", "eligible": True},
            ],
        },
        # 4. Open program with zero scopes (must NOT trigger enum fallback)
        {
            "platform": "bugcrowd",
            "handle": "open-empty",
            "name": "Open Empty",
            "url": "https://bugcrowd.com/engagements/open-empty",
            "offers_bounty": True,
            "paused": False,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [],
        },
        # 5. Live open program with explicit out-of-scope rule (must NEVER fall back)
        {
            "platform": "bugcrowd",
            "handle": "live-prog",
            "name": "Live Prog",
            "url": "https://bugcrowd.com/engagements/live-prog",
            "offers_bounty": True,
            "paused": False,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "*.live.example.com", "type": "WILDCARD", "eligible": True},
                {"identifier": "oos.live.example.com", "type": "URL", "eligible": False},
            ],
        },
    ]
    hackerone = [
        # 6. Paused program with live scopes (verified paused)
        {
            "platform": "hackerone",
            "handle": "paused-with-scope",
            "name": "Paused With Scope",
            "url": "https://hackerone.com/paused-with-scope",
            "offers_bounty": True,
            "paused": True,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "*.paused.example.com", "type": "WILDCARD", "eligible": True},
                {"identifier": "www.cms.gov", "type": "URL", "eligible": True},
            ],
        },
        # 7. Paused program with empty scopes (coupang_tw case)
        {
            "platform": "hackerone",
            "handle": "paused-empty",
            "name": "Paused Empty",
            "url": "https://hackerone.com/paused-empty",
            "offers_bounty": True,
            "paused": True,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [],
        },
        # 8. Paused program with excl-only rule (must NOT trigger enum fallback)
        {
            "platform": "hackerone",
            "handle": "paused-excl-only",
            "name": "Paused Excl Only",
            "url": "https://hackerone.com/paused-excl-only",
            "offers_bounty": True,
            "paused": True,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [
                {"identifier": "oos-only.example.com", "type": "URL", "eligible": False},
            ],
        },
    ]
    intigriti = [
        # 9. Nested handle stored under differently-cased directory
        {
            "platform": "intigriti",
            "handle": "acme/prog",
            "name": "Acme Nested",
            "url": "https://www.intigriti.com/programs/acme/prog/detail",
            "offers_bounty": True,
            "paused": True,
            "fetched_at": "2026-12-23T00:00:00Z",
            "scopes": [],
        },
    ]
    _write_json(root / "platforms" / "bugcrowd.json", bugcrowd)
    _write_json(root / "platforms" / "hackerone.json", hackerone)
    _write_json(root / "platforms" / "intigriti.json", intigriti)

    # Enum data for cms-redacted (intact meta.json + hostnames.txt with junk & shared host)
    _write_json(root / "enum" / "bugcrowd" / "cms-redacted" / "meta.json", {
        "handle": "cms-redacted",
        "wildcards": ["cms.gov", "*.bluebutton.cms.gov", "████████"],
        "direct_hosts": ["qpp.cms.gov", "████████"],
    })
    _write_text(root / "enum" / "bugcrowd" / "cms-redacted" / "hostnames.txt", [
        "www.cms.gov",
        "qpp.cms.gov",
        "github.com",
        "████████",
    ])
    # Enum data for wiped-meta (meta.json has only redactions; hostnames.txt has real host)
    _write_json(root / "enum" / "bugcrowd" / "wiped-meta" / "meta.json", {
        "handle": "wiped-meta",
        "wildcards": [],
        "direct_hosts": ["████████"],
    })
    _write_text(root / "enum" / "bugcrowd" / "wiped-meta" / "hostnames.txt", [
        "app.wiped.example.com",
        "████████",
    ])
    # Enum data for vdp-redacted
    _write_text(root / "enum" / "bugcrowd" / "vdp-redacted" / "hostnames.txt", [
        "vdp.example.com",
    ])
    # Enum data for open-empty (must NOT be used)
    _write_text(root / "enum" / "bugcrowd" / "open-empty" / "hostnames.txt", [
        "stale-open.example.com",
    ])
    # Enum data for delisted program (must NOT be used)
    _write_text(root / "enum" / "bugcrowd" / "delisted" / "hostnames.txt", [
        "ghost.example.com",
    ])
    # Enum data for paused-empty
    _write_json(root / "enum" / "hackerone" / "paused-empty" / "meta.json", {
        "handle": "paused-empty",
        "wildcards": [],
        "direct_hosts": ["api.pausedempty.example.com"],
    })
    _write_text(root / "enum" / "hackerone" / "paused-empty" / "hostnames.txt", [
        "api.pausedempty.example.com",
        "dead.pausedempty.example.com",
    ])
    # Enum data for live-prog (contains an OOS host; must remain OOS)
    _write_text(root / "enum" / "bugcrowd" / "live-prog" / "hostnames.txt", [
        "ok.live.example.com",
        "oos.live.example.com",
    ])
    # Enum data for paused-with-scope
    _write_text(root / "enum" / "hackerone" / "paused-with-scope" / "hostnames.txt", [
        "a.paused.example.com",
    ])
    # Enum data for paused-excl-only (must NOT be used)
    _write_text(root / "enum" / "hackerone" / "paused-excl-only" / "hostnames.txt", [
        "stale-excl.example.com",
    ])
    # Enum data for nested handle with different casing
    _write_text(root / "enum" / "intigriti" / "Acme" / "Prog" / "hostnames.txt", [
        "nested.acme.example.com",
    ])
    # DNS snapshot for --resolved check
    _write_text(root / "dns" / "hackerone" / "paused-empty" / "resolved.txt", [
        "api.pausedempty.example.com",
    ])
    _write_text(root / "dns" / "bugcrowd" / "cms-redacted" / "resolved.txt", [
        "www.cms.gov",
    ])


def _run(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True,
        text=True,
    )


class TestHasRedactedWebScopes(unittest.TestCase):
    def test_cases(self):
        self.assertTrue(cs.has_redacted_web_scopes({
            "scopes": [
                {"type": "URL", "identifier": "████"},
                {"type": "WILDCARD", "identifier": "███.example.com"},
                {"type": "URL", "identifier": "   "},
            ]
        }))
        self.assertFalse(cs.has_redacted_web_scopes({
            "scopes": [
                {"type": "URL", "identifier": "████"},
                {"type": "URL", "identifier": "real.example.com"},
            ]
        }))
        self.assertFalse(cs.has_redacted_web_scopes({"scopes": []}))
        self.assertFalse(cs.has_redacted_web_scopes({
            "scopes": [{"type": "ANDROID", "identifier": "████"}]
        }))


class TestCompileScopeEnumFallback(unittest.TestCase):
    def test_default_and_include_paused_vs_enum_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_fixture(root)

            # Default: no paused, no redacted fallback
            r_def = _run("compile_scope.py", "--results-dir", str(root), "--no-blacklist", "--keep-noise")
            self.assertEqual(r_def.returncode, 0, r_def.stderr)
            hosts_def = set(r_def.stdout.splitlines())
            self.assertIn("ok.live.example.com", hosts_def)
            self.assertNotIn("www.cms.gov", hosts_def)
            self.assertNotIn("a.paused.example.com", hosts_def)
            self.assertNotIn("app.wiped.example.com", hosts_def)
            self.assertNotIn("api.pausedempty.example.com", hosts_def)

            # --include-paused alone: includes paused-with-scope, excludes zero-rule fallback
            r_p = _run("compile_scope.py", "--results-dir", str(root), "--include-paused", "--no-blacklist", "--keep-noise")
            self.assertEqual(r_p.returncode, 0, r_p.stderr)
            hosts_p = set(r_p.stdout.splitlines())
            self.assertIn("a.paused.example.com", hosts_p)
            self.assertIn("www.cms.gov", hosts_p)  # from paused-with-scope
            self.assertNotIn("qpp.cms.gov", hosts_p)
            self.assertNotIn("app.wiped.example.com", hosts_p)
            self.assertNotIn("api.pausedempty.example.com", hosts_p)

            # --enum-fallback implies --include-paused and pulls fallback hosts
            r_fb = _run("compile_scope.py", "--results-dir", str(root), "--enum-fallback", "--no-blacklist", "--keep-noise", "--tsv")
            self.assertEqual(r_fb.returncode, 0, r_fb.stderr)
            self.assertIn("included 5 paused/redacted programs", r_fb.stderr)
            rows = {}
            for line in r_fb.stdout.splitlines():
                host, progs, bounty, src = line.split("\t")
                rows[host] = (progs, bounty, src)

            self.assertIn("a.paused.example.com", rows)
            self.assertEqual(rows["qpp.cms.gov"], ("bugcrowd/cms-redacted", "yes", "enum-fallback"))
            self.assertEqual(rows["bluebutton.cms.gov"], ("bugcrowd/cms-redacted", "yes", "enum-fallback"))
            self.assertEqual(rows["app.wiped.example.com"], ("bugcrowd/wiped-meta", "yes", "enum-fallback"))
            self.assertEqual(rows["vdp.example.com"], ("bugcrowd/vdp-redacted", "no", "enum-fallback"))
            self.assertEqual(rows["api.pausedempty.example.com"], ("hackerone/paused-empty", "yes", "enum-fallback"))
            self.assertEqual(rows["nested.acme.example.com"], ("intigriti/acme/prog", "yes", "enum-fallback"))
            # Excluded cases
            self.assertNotIn("github.com", rows)  # SHARED_HOSTS filtered
            self.assertNotIn("stale-open.example.com", rows)  # open zero-rule
            self.assertNotIn("stale-excl.example.com", rows)  # paused with excl-only rule
            self.assertNotIn("ghost.example.com", rows)  # delisted
            self.assertNotIn("oos.live.example.com", rows)  # live OOS never overridden
            self.assertFalse(any("█" in h for h in rows))

            # --keep-shared allows github.com from fallback hostnames.txt
            r_ks = _run("compile_scope.py", "--results-dir", str(root), "--enum-fallback", "--keep-shared", "--no-blacklist", "--keep-noise")
            self.assertEqual(r_ks.returncode, 0, r_ks.stderr)
            self.assertIn("github.com", set(r_ks.stdout.splitlines()))

            # --bounty-only excludes non-bounty fallback program and reports exact count
            r_bo = _run("compile_scope.py", "--results-dir", str(root), "--enum-fallback", "--bounty-only", "--no-blacklist", "--keep-noise")
            self.assertEqual(r_bo.returncode, 0, r_bo.stderr)
            self.assertIn("included 4 paused/redacted programs", r_bo.stderr)
            hosts_bo = set(r_bo.stdout.splitlines())
            self.assertIn("app.wiped.example.com", hosts_bo)
            self.assertNotIn("vdp.example.com", hosts_bo)

            # --resolved filters fallback hosts against DNS snapshots
            r_res = _run("compile_scope.py", "--results-dir", str(root), "--enum-fallback", "--resolved", "--no-blacklist", "--keep-noise")
            self.assertEqual(r_res.returncode, 0, r_res.stderr)
            hosts_res = set(r_res.stdout.splitlines())
            self.assertIn("api.pausedempty.example.com", hosts_res)
            self.assertIn("www.cms.gov", hosts_res)
            self.assertNotIn("dead.pausedempty.example.com", hosts_res)
            self.assertNotIn("app.wiped.example.com", hosts_res)

            # --mode wildcards and --mode patterns
            r_wc = _run("compile_scope.py", "--results-dir", str(root), "--mode", "wildcards", "--enum-fallback")
            self.assertEqual(r_wc.returncode, 0, r_wc.stderr)
            wc = set(r_wc.stdout.splitlines())
            self.assertIn("cms.gov", wc)
            self.assertIn("bluebutton.cms.gov", wc)
            self.assertNotIn("qpp.cms.gov", wc)

            r_pat = _run("compile_scope.py", "--results-dir", str(root), "--mode", "patterns", "--enum-fallback")
            self.assertEqual(r_pat.returncode, 0, r_pat.stderr)
            pats = set(r_pat.stdout.splitlines())
            self.assertIn("*.cms.gov", pats)
            self.assertIn("qpp.cms.gov", pats)

            # --enum-fallback --no-enum errors cleanly
            r_err = _run("compile_scope.py", "--results-dir", str(root), "--enum-fallback", "--no-enum")
            self.assertNotEqual(r_err.returncode, 0)


class TestLookupEnumFallback(unittest.TestCase):
    def test_lookup_matching_and_sorting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_fixture(root)
            roots = [(root, False)]

            # Without --enum-fallback: redacted/empty programs are invisible
            progs_def = lk.load_programs(roots, enum_fallback=False)
            res_def = lk.lookup(progs_def, "new.cms.gov", False)
            self.assertFalse(res_def["summary"]["matches_program"])

            # With --enum-fallback
            progs_fb = lk.load_programs(roots, enum_fallback=True)

            # Unseen subdomain matches meta.json wildcard *.cms.gov
            res_new = lk.lookup(progs_fb, "new.cms.gov", False)
            self.assertTrue(res_new["summary"]["in_scope"])
            self.assertFalse(res_new["summary"]["in_scope_open"])
            self.assertFalse(res_new["summary"]["in_scope_verified"])
            self.assertTrue(res_new["summary"]["in_scope_fallback"])
            self.assertEqual(res_new["matches"][0]["handle"], "cms-redacted")
            self.assertEqual(res_new["matches"][0]["match_source"], "enum_fallback")
            self.assertTrue(res_new["matches"][0]["redacted"])
            self.assertIn("enum fallback", lk.summary_line(res_new))

            # Overlap: www.cms.gov matches verified paused program BEFORE enum fallback
            res_both = lk.lookup(progs_fb, "www.cms.gov", False)
            self.assertEqual([m["handle"] for m in res_both["matches"]], ["paused-with-scope", "cms-redacted"])
            self.assertEqual(res_both["matches"][0]["match_source"], "scope")
            self.assertEqual(res_both["matches"][1]["match_source"], "enum_fallback")
            self.assertTrue(res_both["summary"]["in_scope_verified"])
            self.assertTrue(res_both["summary"]["in_scope_fallback"])
            self.assertFalse(res_both["summary"]["in_scope_open"])
            both_line = lk.summary_line(res_both)
            self.assertIn("PAUSED", both_line)
            self.assertIn("includes enum fallback", both_line)

            # Paused fallback-only summary includes both PAUSED and via enum fallback
            res_pe = lk.lookup(progs_fb, "api.pausedempty.example.com", False)
            pe_line = lk.summary_line(res_pe)
            self.assertIn("PAUSED", pe_line)
            self.assertIn("via enum fallback", pe_line)

            # SHARED_HOSTS are filtered in lookup fallback
            self.assertFalse(lk.lookup(progs_fb, "github.com", False)["summary"]["matches_program"])

            # Wiped meta.json: exact host in hostnames.txt matches, unseen subdomain does not
            res_wiped = lk.lookup(progs_fb, "app.wiped.example.com", False)
            self.assertTrue(res_wiped["summary"]["in_scope_fallback"])
            self.assertEqual(res_wiped["matches"][0]["handle"], "wiped-meta")
            self.assertTrue(res_wiped["matches"][0]["enum"]["enumerated"])
            self.assertFalse(lk.lookup(progs_fb, "other.wiped.example.com", False)["summary"]["matches_program"])

            # Live program with explicit out-of-scope rule never falls back
            res_oos = lk.lookup(progs_fb, "oos.live.example.com", False)
            self.assertEqual(res_oos["matches"][0]["status"], "out-of-scope")
            self.assertEqual(res_oos["matches"][0]["match_source"], "scope")

            # Open zero-rule, excl-only paused, and delisted programs are never matched
            self.assertFalse(lk.lookup(progs_fb, "stale-open.example.com", False)["summary"]["matches_program"])
            self.assertFalse(lk.lookup(progs_fb, "stale-excl.example.com", False)["summary"]["matches_program"])
            self.assertFalse(lk.lookup(progs_fb, "ghost.example.com", False)["summary"]["matches_program"])

            # Case-insensitive nested handle lookup works
            res_nested = lk.lookup(progs_fb, "nested.acme.example.com", False)
            self.assertEqual(res_nested["matches"][0]["handle"], "acme/prog")

            # CLI text, --json, and --in-scope
            r_txt = _run("lookup.py", "--results-dir", str(root), "--enum-fallback", "www.cms.gov")
            self.assertEqual(r_txt.returncode, 0, r_txt.stderr)
            self.assertIn("PAUSED", r_txt.stdout)
            self.assertIn("ENUM FALLBACK", r_txt.stdout)
            self.assertIn("includes enum fallback", r_txt.stdout)

            r_json = _run("lookup.py", "--results-dir", str(root), "--enum-fallback", "--json", "new.cms.gov")
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            payload = json.loads(r_json.stdout)
            self.assertEqual(payload["matches"][0]["match_source"], "enum_fallback")

            r_ins = _run("lookup.py", "--results-dir", str(root), "--enum-fallback", "--in-scope", "oos.live.example.com")
            self.assertEqual(r_ins.returncode, 0, r_ins.stderr)
            self.assertIn("no matching program", r_ins.stdout)

    def test_clean_fallback_host_rejects_public_tlds_and_nondict_meta(self):
        self.assertEqual(cs._clean_fallback_host("*.co.uk", strip_wildcard=True), "")
        self.assertEqual(cs._clean_fallback_host("*.com.au", strip_wildcard=True), "")
        self.assertEqual(cs._clean_fallback_host("*.cms.gov", strip_wildcard=True), "cms.gov")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for payload in ("null", "[]"):
                p = root / "enum" / "bugcrowd" / "badmeta" / "meta.json"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(payload, encoding="utf-8")
                _write_text(root / "enum" / "bugcrowd" / "badmeta" / "hostnames.txt", ["ok.example.com"])
                data = cs.load_enum_fallback([(root, "bugcrowd", "badmeta")])
                self.assertEqual(data[(root, "bugcrowd/badmeta")]["hosts"], {"ok.example.com"})


if __name__ == "__main__":
    unittest.main()
