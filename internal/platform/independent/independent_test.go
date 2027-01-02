package independent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/maple-slop/assets/internal/fetcher"
	"github.com/maple-slop/assets/internal/platform"
)

type sc struct {
	id       string
	typ      platform.AssetType
	eligible bool
}

func simplify(scopes []platform.Scope) []sc {
	out := make([]sc, 0, len(scopes))
	for _, s := range scopes {
		out = append(out, sc{s.Identifier, s.Type, s.Eligible})
	}
	return out
}

func equal(a, b []sc) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Regression examples for the heuristics, taken from real entry shapes. Not exhaustive by design.
func TestParseLine(t *testing.T) {
	const (
		U = platform.AssetURL
		W = platform.AssetWildcard
		A = platform.AssetAPI
		O = platform.AssetOther
	)
	cases := []struct {
		raw, hint string
		eligible  bool
		want      []sc
	}{
		{"ably.com", "web", true, []sc{{"ably.com", U, true}}},
		{"*.ably.com", "web", true, []sc{{"*.ably.com", W, true}}},
		{"rest.ably.io", "api", true, []sc{{"rest.ably.io", A, true}}},
		{"https://cribl.cloud/", "", true, []sc{{"https://cribl.cloud", U, true}}},
		{"axispay.tech/*", "This marketing site and all its subpages", true, []sc{{"axispay.tech", U, true}}},
		{"www.abhieo.in (Main website)", "", true, []sc{{"www.abhieo.in", U, true}}},
		{"All subdomains (*.abhieo.in)", "", true, []sc{{"*.abhieo.in", W, true}}},
		{"All _.bentley.com subdomains", "web", true, []sc{{"*.bentley.com", W, true}}},
		{"checkmk.com website and its subdomains", "", true, []sc{{"checkmk.com", U, true}, {"*.checkmk.com", W, true}}},
		{"range.org and all *.range.org subdomains", "", true, []sc{{"range.org", U, true}, {"*.range.org", W, true}}},
		{"Including kindo.ai, app.kindo.ai, and all related subdomains: the main site.", "", true,
			[]sc{{"kindo.ai", U, true}, {"app.kindo.ai", U, true}, {"*.kindo.ai", W, true}}},
		{"*.bambulab.com and makerworld.com", "web", true, []sc{{"*.bambulab.com", W, true}, {"makerworld.com", U, true}}},
		{"core.do.de / core.resellerinterface.de", "api", true, []sc{{"core.do.de", A, true}, {"core.resellerinterface.de", A, true}}},
		{"www.betterteam.com\tOur website.", "", true, []sc{{"www.betterteam.com", U, true}}},
		{"Host\tDescription", "", true, nil},
		{"Our Google Cloud Storage buckets\tstorage.googleapis.com/x", "", true, []sc{{"Our Google Cloud Storage buckets", O, true}}},
		{"*.atmail.com, including www.atmail.com. Excluding billing.atmail.com", "", true,
			[]sc{{"*.atmail.com", W, true}, {"billing.atmail.com", U, false}}},
		{"Accepted targets are coderpad.io and all its existing subdomains, with the exception of trustcenter.coderpad.io, status.coderpad.io", "", true,
			[]sc{{"coderpad.io", U, true}, {"*.coderpad.io", W, true}, {"trustcenter.coderpad.io", U, false}, {"status.coderpad.io", U, false}}},
		{"api.pokee.ai — public-facing API endpoints", "", true, []sc{{"api.pokee.ai", U, true}}},
		{"Public API (blazephoenix.xyz/api)", "", true, []sc{{"blazephoenix.xyz/api", U, true}}},
		{"Official Domain: .nelko.net", "", true, []sc{{"*.nelko.net", W, true}}},
		{"whirlpool.com.py", "", true, []sc{{"whirlpool.com.py", U, true}}},
		{"github.com/mishmar-io/mishmar", "", true, []sc{{"github.com/mishmar-io/mishmar", platform.AssetSource, true}}},
		{"https://play.google.com/store/apps/details?id=x.y", "", true, []sc{{"https://play.google.com/store/apps/details?id=x.y", platform.AssetAndroid, true}}},
		{"storage.googleapis.com", "", true, []sc{{"storage.googleapis.com", O, true}}},
		{"Smart contracts", "Smart contracts", true, []sc{{"Smart contracts", O, true}}},
		{"Firmware updates", "hardware", true, []sc{{"Firmware updates", platform.AssetHardware, true}}},

		// Out-of-scope lines: only host-only lines (or explicit examples) become exclusions; prose
		// mentioning the program's own domain must not.
		{"srm.bambulab.com", "", false, []sc{{"srm.bambulab.com", U, false}}},
		{"https://login.cribl.cloud (Auth0)", "", false, []sc{{"https://login.cribl.cloud", U, false}}},
		{"Hosting provider, ISP, registrar, certificate authority, or any systems not owned by csint.pro.", "", false,
			[]sc{{"Hosting provider, ISP, registrar, certificate authority, or any systems not owned by csint.pro.", O, false}}},
		{"Findings in development or staging instances created on https://dashboard.clerk.com", "", false,
			[]sc{{"Findings in development or staging instances created on https://dashboard.clerk.com", O, false}}},
		{"Disclosure of known public files or directories (e.g. robots.txt)", "", false,
			[]sc{{"Disclosure of known public files or directories (e.g. robots.txt)", O, false}}},
		{"Ably subdomains served by third parties, such as support.ably.com", "", false, []sc{{"support.ably.com", U, false}}},
		{"api.pokee.ai — not tested", "", false, []sc{{"api.pokee.ai — not tested", O, false}}},
	}
	for _, c := range cases {
		got := simplify(ParseLine(c.raw, c.hint, c.eligible))
		if !equal(got, c.want) {
			t.Errorf("ParseLine(%q, %q, %v)\n got  %v\n want %v", c.raw, c.hint, c.eligible, got, c.want)
		}
	}
}

func TestSlugify(t *testing.T) {
	for in, want := range map[string]string{
		"Zürcher Kantonalbank": "zurcher-kantonalbank",
		"Pathé":                "pathe",
		"atmail.com":           "atmail-com",
		"  ../Weird//Name  ":   "weird-name",
		"C-SINT":               "c-sint",
		"日本":                   "",
	} {
		if got := Slugify(in); got != want {
			t.Errorf("Slugify(%q) = %q, want %q", in, got, want)
		}
	}
}

func readFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/sample.yml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readPDFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/sample_pd.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseFixture(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	progs, err := Parse(readFixture(t), now)
	if err != nil {
		t.Fatal(err)
	}
	byHandle := map[string]platform.Program{}
	var handles []string
	for _, p := range progs {
		byHandle[p.Handle] = p
		handles = append(handles, p.Handle)
		if p.Platform != "independent" || !p.FetchedAt.Equal(now) || p.Scopes == nil {
			t.Errorf("%s: bad common fields %+v", p.Handle, p)
		}
	}
	if len(progs) != 6 {
		t.Fatalf("got %d programs: %v", len(progs), handles)
	}

	ex := byHandle["example-bounty"]
	if !ex.OffersBounty || ex.Paused || ex.Name != "Example Bounty" || ex.URL != "https://example.com/security" {
		t.Errorf("example-bounty: %+v", ex)
	}
	wantEx := []sc{
		{"*.example.com", platform.AssetWildcard, true},
		{"Hosting provider, ISP, or any systems not owned by example.com.", platform.AssetOther, false},
		{"Smart contracts", platform.AssetOther, true},
		{"api.example.com", platform.AssetAPI, true},
		{"example.com", platform.AssetURL, true},
		{"status.example.com", platform.AssetURL, false},
		{"support.example.com", platform.AssetURL, false},
		{"www.example.com", platform.AssetURL, true},
	}
	if got := simplify(ex.Scopes); !equal(got, wantEx) {
		t.Errorf("example-bounty scopes\n got  %v\n want %v", got, wantEx)
	}

	zp := byHandle["zurcher-pathe"]
	if !zp.Paused || !zp.OffersBounty || len(zp.Scopes) != 2 {
		t.Errorf("zurcher-pathe: %+v", zp)
	}
	if p := byHandle["prose-only"]; p.OffersBounty || len(p.Scopes) != 0 {
		t.Errorf("prose-only: %+v", p)
	}

	// "Twin" and "twin" slug-collide with different URLs: both get a URL-hash suffix.
	var twins []platform.Program
	for _, p := range progs {
		if strings.HasPrefix(p.Handle, "twin-") {
			twins = append(twins, p)
		}
	}
	if len(twins) != 2 || len(twins[0].Handle) != len("twin-")+6 {
		t.Fatalf("twins: %v", handles)
	}
	for _, p := range twins {
		if p.Name == "twin" && !p.OffersBounty {
			t.Errorf("twin with max_payout \"1,000\" should offer bounty")
		}
	}

	// Same name and URL: merged.
	if d := byHandle["dup-co"]; len(d.Scopes) != 2 {
		t.Errorf("dup-co not merged: %+v", d)
	}
}

func TestParseHandlesStableUnderReorder(t *testing.T) {
	a := []byte("companies:\n- company: Twin\n  url: https://a.example/\n- company: twin\n  url: https://b.example/\n- company: Other\n  url: https://c.example/\n")
	b := []byte("companies:\n- company: Other\n  url: https://c.example/\n- company: twin\n  url: https://b.example/\n- company: Twin\n  url: https://a.example/\n")
	pa, err := Parse(a, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := Parse(b, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	handles := func(ps []platform.Program) map[string]string {
		m := map[string]string{}
		for _, p := range ps {
			m[p.URL] = p.Handle
		}
		return m
	}
	ha, hb := handles(pa), handles(pb)
	for u, h := range ha {
		if hb[u] != h {
			t.Errorf("%s: handle %q vs %q", u, h, hb[u])
		}
	}
}

func TestParseErrors(t *testing.T) {
	for name, body := range map[string]string{
		"invalid yaml":   "companies: [",
		"empty":          "",
		"no companies":   "companies: []\n",
		"mostly invalid": "companies:\n- company: A\n  url: ftp://a\n- company: ''\n  url: https://b.example\n- company: C\n  url: https://c.example\n",
	} {
		if _, err := Parse([]byte(body), time.Time{}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// A few bad entries among many are skipped.
	var sb strings.Builder
	sb.WriteString("companies:\n- company: Bad\n  url: not-a-url\n")
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		sb.WriteString("- company: " + n + "\n  url: https://" + n + ".example/\n")
	}
	progs, err := Parse([]byte(sb.String()), time.Time{})
	if err != nil || len(progs) != 6 {
		t.Errorf("got %d programs, err %v", len(progs), err)
	}
}

func TestScrapeHTTP(t *testing.T) {
	fixture := readFixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.yml":
			_, _ = w.Write(fixture)
		case "/empty.yml":
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	deps := platform.Deps{Fetcher: fetcher.New(fetcher.WithMaxRetries(0))}
	ctx := context.Background()

	s := NewWithURL(deps, srv.URL+"/ok.yml")
	if s.Name() != "independent" {
		t.Errorf("name %q", s.Name())
	}
	progs, err := s.Scrape(ctx)
	if err != nil || len(progs) != 6 {
		t.Fatalf("ok: %d programs, err %v", len(progs), err)
	}
	for _, path := range []string{"/missing.yml", "/empty.yml"} {
		if _, err := NewWithURL(deps, srv.URL+path).Scrape(ctx); err == nil {
			t.Errorf("%s: expected error", path)
		}
	}
}

func TestParseProjectDiscovery(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	progs, err := ParseProjectDiscovery(readPDFixture(t), now)
	if err != nil {
		t.Fatal(err)
	}
	byHandle := map[string]platform.Program{}
	for _, p := range progs {
		byHandle[p.Handle] = p
	}
	// 5 major-platform entries (hackerone, bugcrowd, intigriti, yeswehack, hackenproof) skipped.
	if len(progs) != 6 {
		t.Fatalf("got %d programs, want 6: %v", len(progs), byHandle)
	}
	for _, skipped := range []string{"h1-program", "bc-program", "intigriti-program", "ywh-program", "hp-program"} {
		if _, ok := byHandle[skipped]; ok {
			t.Errorf("should have filtered scraped platform program %q", skipped)
		}
	}
	// Google keeps youtube.com (trailing dot stripped, not filtered by sharedHosts) and real TLDs
	// like .md, while dropping invalid/hyphen-edge/IP/bad-TLD domains.
	g := byHandle["google"]
	wantGoogle := []sc{
		{"*.google.com", platform.AssetWildcard, true},
		{"*.google.md", platform.AssetWildcard, true},
		{"*.youtube.com", platform.AssetWildcard, true},
	}
	if !g.OffersBounty || !equal(simplify(g.Scopes), wantGoogle) {
		t.Errorf("google: bounty=%v scopes=%v, want %v", g.OffersBounty, simplify(g.Scopes), wantGoogle)
	}
	// Facebook keeps facebook.com.
	fb := byHandle["facebook"]
	wantFB := []sc{
		{"*.facebook.com", platform.AssetWildcard, true},
		{"*.fb.com", platform.AssetWildcard, true},
	}
	if !fb.OffersBounty || !equal(simplify(fb.Scopes), wantFB) {
		t.Errorf("facebook: bounty=%v scopes=%v, want %v", fb.OffersBounty, simplify(fb.Scopes), wantFB)
	}
	// Unscraped smaller platforms like bugbounty.ch are kept.
	sw, ok := byHandle["swiss-vdp"]
	if !ok || sw.OffersBounty || !equal(simplify(sw.Scopes), []sc{{"*.swiss.example", platform.AssetWildcard, true}}) {
		t.Errorf("swiss-vdp: %+v", sw)
	}
}

func TestParseProjectDiscoveryErrors(t *testing.T) {
	for name, body := range map[string]string{
		"invalid json":   `{`,
		"empty":          ``,
		"no programs":    `{"programs": []}`,
		"all scraped":    `{"programs": [{"name": "H1", "url": "https://hackerone.com/h1", "domains": ["h1.com"]}]}`,
		"no domains":     `{"programs": [{"name": "A", "url": "https://a.example", "domains": []}, {"name": "B", "url": "https://b.example"}]}`,
		"mostly invalid": `{"programs": [{"name": "", "url": "https://a.example"}, {"name": "B", "url": "ftp://b.example"}, {"name": "C", "url": "https://c.example", "domains": ["c.example"]}]}`,
	} {
		if _, err := ParseProjectDiscovery([]byte(body), time.Time{}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// A few invalid entries below maxInvalidRatio are skipped without failing.
	body := `{"programs": [
		{"name": "Bad", "url": "https://:443/nohost", "domains": ["bad.example"]},
		{"name": "A", "url": "https://a.example", "domains": ["a.example"]},
		{"name": "B", "url": "https://b.example", "domains": ["b.example"]},
		{"name": "C", "url": "https://c.example", "domains": ["c.example"]},
		{"name": "D", "url": "https://d.example", "domains": ["d.example"]},
		{"name": "E", "url": "https://e.example", "domains": ["e.example"]}
	]}`
	progs, err := ParseProjectDiscovery([]byte(body), time.Time{})
	if err != nil || len(progs) != 5 {
		t.Errorf("below maxInvalidRatio: got %d programs, err %v", len(progs), err)
	}
}

func TestIsScrapedPlatformURL(t *testing.T) {
	cases := map[string]bool{
		"https://hackerone.com/acme":            true,
		"https://WWW.HACKERONE.COM:443/acme":    true,
		"https://app.intigriti.com./programs/a": true,
		"https://dashboard.hackenproof.com/x":   true,
		"https://yeswehack.com/programs/x":      true,
		"https://bugcrowd.com/x":                true,
		"https://notbugcrowd.com/x":             false,
		"https://app.bugbounty.ch/x":            false,
		"https://security.apple.com":            false,
	}
	for u, want := range cases {
		if got := isScrapedPlatformURL(u); got != want {
			t.Errorf("isScrapedPlatformURL(%q) = %v, want %v", u, got, want)
		}
	}
}

func TestCanonicalURL(t *testing.T) {
	cases := [][2]string{
		{"https://www.Example.COM./security/", "example.com/security"},
		{"http://example.com:80/security", "example.com/security"},
		{"https://example.com:443/security#top", "example.com/security"},
		{"https://example.com:8443/security?a=1", "example.com:8443/security?a=1"},
	}
	for _, c := range cases {
		if got := canonicalURL(c[0]); got != c[1] {
			t.Errorf("canonicalURL(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestParsePDDomain(t *testing.T) {
	valid := map[string]string{
		"Google.COM":           "*.google.com",
		"https://example.com/": "*.example.com",
		"*.sub.example.com":    "*.sub.example.com",
		".example.org.":        "*.example.org",
		"example.md":           "*.example.md",
		"example.zip":          "*.example.zip",
		"example.xn--p1ai":     "*.example.xn--p1ai",
	}
	for in, want := range valid {
		sc, ok := parsePDDomain(in)
		if !ok || sc.Identifier != want || sc.Type != platform.AssetWildcard || !sc.Eligible {
			t.Errorf("parsePDDomain(%q) = (%+v, %v), want %q", in, sc, ok, want)
		}
	}
	for _, bad := range []string{"", "localhost", "-foo.com", "foo-.com", "foo.a", "1.2.3.4", "1.2.3.4a", "a_b.com", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 128) + "com"} {
		if sc, ok := parsePDDomain(bad); ok {
			t.Errorf("parsePDDomain(%q) unexpectedly accepted: %+v", bad, sc)
		}
	}
}

func TestFinalizeEntriesEdgeCases(t *testing.T) {
	// Status-less PD entry before a paused Lissy93 entry on the same slug+URL must still end up paused.
	pdFirst := []entry{
		{slug: "acme", canonURL: "acme.example/sec", hasStatus: false, prog: platform.Program{Platform: name, Name: "Acme", URL: "https://acme.example/sec"}},
		{slug: "acme", canonURL: "acme.example/sec", hasStatus: true, prog: platform.Program{Platform: name, Name: "Acme", URL: "https://acme.example/sec", Paused: true}},
	}
	got := finalizeEntries(pdFirst)
	if len(got) != 1 || !got[0].Paused {
		t.Fatalf("PD-before-paused-Lissy: got %+v", got)
	}

	// Cross-source slug collision with different URLs produces distinct hashed handles independent of order.
	a := entry{slug: "acme", canonURL: "acme.example/one", prog: platform.Program{Platform: name, Name: "Acme", URL: "https://acme.example/one"}}
	b := entry{slug: "acme", canonURL: "acme.example/two", prog: platform.Program{Platform: name, Name: "Acme", URL: "https://acme.example/two"}}
	ab := finalizeEntries([]entry{a, b})
	ba := finalizeEntries([]entry{b, a})
	if len(ab) != 2 || ab[0].Handle != ba[0].Handle || ab[1].Handle != ba[1].Handle || !strings.HasPrefix(ab[0].Handle, "acme-") {
		t.Fatalf("cross-source collision handles not stable: %+v vs %+v", ab, ba)
	}
}

func TestParseCombinedAndHTTP(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	lissy := readFixture(t)
	pd := readPDFixture(t)

	progs, err := ParseCombined(lissy, pd, now)
	if err != nil {
		t.Fatal(err)
	}
	byHandle := map[string]platform.Program{}
	for _, p := range progs {
		byHandle[p.Handle] = p
	}
	// 6 from Lissy + 6 from PD - 2 merged (example-bounty, zurcher-pathe) = 10.
	if len(progs) != 10 {
		t.Fatalf("got %d programs, want 10", len(progs))
	}

	// Example Bounty merged across www./trailing-slash URL difference, keeping Lissy93 metadata + adding PD wildcards.
	ex := byHandle["example-bounty"]
	if !ex.OffersBounty || ex.URL != "https://example.com/security" {
		t.Errorf("example-bounty metadata: %+v", ex)
	}
	var hasExtra, hasStatusOOS bool
	for _, s := range ex.Scopes {
		if s.Identifier == "*.extra.example.com" && s.Type == platform.AssetWildcard && s.Eligible {
			hasExtra = true
		}
		if s.Identifier == "status.example.com" && !s.Eligible {
			hasStatusOOS = true
		}
	}
	if !hasExtra || !hasStatusOOS {
		t.Errorf("example-bounty merged scopes missing expected entries: %+v", ex.Scopes)
	}

	// Zürcher Pathé was paused in Lissy93; merging PD (which has no status field) must keep Paused=true.
	zp := byHandle["zurcher-pathe"]
	if !zp.Paused || !zp.OffersBounty {
		t.Errorf("zurcher-pathe should remain paused and bounty-eligible after PD merge: %+v", zp)
	}

	// Combined HTTP scrape: succeeds when both respond, fails if either fails.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lissy.yml":
			_, _ = w.Write(lissy)
		case "/pd.json":
			_, _ = w.Write(pd)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	deps := platform.Deps{Fetcher: fetcher.New(fetcher.WithMaxRetries(0))}
	ctx := context.Background()

	got, err := NewWithURLs(deps, srv.URL+"/lissy.yml", srv.URL+"/pd.json").Scrape(ctx)
	if err != nil || len(got) != 10 {
		t.Fatalf("combined scrape: %d programs, err %v", len(got), err)
	}
	if _, err := NewWithURLs(deps, srv.URL+"/missing.yml", srv.URL+"/pd.json").Scrape(ctx); err == nil {
		t.Errorf("expected error when lissy source fails")
	}
	if _, err := NewWithURLs(deps, srv.URL+"/lissy.yml", srv.URL+"/missing.json").Scrape(ctx); err == nil {
		t.Errorf("expected error when projectdiscovery source fails")
	}
	if _, err := NewWithURLs(deps, "", "").Scrape(ctx); err == nil {
		t.Errorf("expected error when no sources configured")
	}
}
