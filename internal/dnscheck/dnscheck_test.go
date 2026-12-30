package dnscheck

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maple-slop/assets/internal/store"
)

// fakeDNS answers from a table; names under a wildcard zone get its answer.
type fakeDNS struct {
	exact     map[string]Record
	wildcards map[string]Record // zone -> answer for any name below it
	calls     [][]string
	fail      map[string]int // host -> number of lookups that time out
}

func (f *fakeDNS) resolve(_ context.Context, hosts []string) (map[string]Record, error) {
	f.calls = append(f.calls, append([]string(nil), hosts...))
	out := map[string]Record{}
	for _, h := range hosts {
		if f.fail[h] > 0 {
			f.fail[h]--
			continue
		}
		if r, ok := f.exact[h]; ok {
			r.Host = h
			out[h] = r
			continue
		}
		for z, r := range f.wildcards {
			if strings.HasSuffix(h, "."+z) {
				r.Host = h
				out[h] = r
				break
			}
		}
	}
	return out, nil
}

func writeHosts(t *testing.T, enum, plat, handle string, hosts ...string) {
	t.Helper()
	dir := filepath.Join(enum, plat, handle)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteData(filepath.Join(dir, "hostnames.txt"), []byte(strings.Join(hosts, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := store.ReadData(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

func readMetaFile(t *testing.T, path string) Meta {
	t.Helper()
	raw, err := store.ReadData(path)
	if err != nil {
		t.Fatal(err)
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRunFlagsWildcardAnswers(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "bugcrowd", "shop",
		"shop.example", "api.shop.example", "myshop.shop.example", "dead.other.example", "www.other.example")
	dns := &fakeDNS{
		exact: map[string]Record{
			"shop.example":      {A: []string{"1.1.1.1"}},
			"api.shop.example":  {A: []string{"2.2.2.2"}, CNAME: []string{"cdn.example"}},
			"www.other.example": {A: []string{"3.3.3.3"}},
		},
		wildcards: map[string]Record{"shop.example": {A: []string{"9.9.9.9"}}},
	}
	n, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Resolve: dns.resolve})
	if err != nil || n != 1 {
		t.Fatalf("Run = %d, %v", n, err)
	}
	dir := filepath.Join(out, "bugcrowd", "shop")
	got := strings.Join(readLines(t, filepath.Join(dir, "resolved.txt")), ",")
	if want := "api.shop.example,shop.example,www.other.example"; got != want {
		t.Fatalf("resolved = %s, want %s", got, want)
	}
	m := readMetaFile(t, filepath.Join(dir, "meta.json"))
	if m.Hosts != 5 || m.Resolved != 4 || m.Wildcard != 1 {
		t.Fatalf("meta = %+v", m)
	}
	recs := readRecords(filepath.Join(dir, "dns.jsonl"))
	if !recs["myshop.shop.example"].Wildcard || recs["api.shop.example"].Wildcard {
		t.Fatalf("records = %+v", recs)
	}
}

func TestRunRechecksPreviouslyResolvedHosts(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "h1", "p", "a.example.org", "b.example.org")
	dns := &fakeDNS{exact: map[string]Record{
		"a.example.org": {A: []string{"1.2.3.4"}},
		"b.example.org": {A: []string{"1.2.3.5"}},
	}}
	if _, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Resolve: dns.resolve}); err != nil {
		t.Fatal(err)
	}
	dns.fail = map[string]int{"b.example.org": 1} // times out once
	dns.calls = nil
	if _, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Resolve: dns.resolve}); err != nil {
		t.Fatal(err)
	}
	if got := readLines(t, filepath.Join(out, "h1", "p", "resolved.txt")); len(got) != 2 {
		t.Fatalf("resolved = %v, want both hosts", got)
	}
	if len(dns.calls) != 3 || strings.Join(dns.calls[1], ",") != "b.example.org" {
		t.Fatalf("calls = %v, want hosts, recheck of b, probes", dns.calls)
	}
}

func TestRunHoldsBackCollapsedResult(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	var hosts []string
	exact := map[string]Record{}
	for i := 0; i < 30; i++ {
		h := string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.net"
		hosts = append(hosts, h)
		exact[h] = Record{A: []string{"5.5.5.5"}}
	}
	writeHosts(t, enum, "ywh", "p", hosts...)
	dns := &fakeDNS{exact: exact}
	cfg := Config{EnumDir: enum, OutDir: out, Resolve: dns.resolve}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	dns.exact = map[string]Record{} // everything fails: looks like a broken run
	for run := 1; run <= 3; run++ {
		if _, err := Run(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		n := len(readLines(t, filepath.Join(out, "ywh", "p", "resolved.txt")))
		if run < 3 && n != 30 {
			t.Fatalf("run %d: resolved %d, want previous 30 kept", run, n)
		}
		if run == 3 && n != 0 {
			t.Fatalf("run %d: resolved %d, want the outage accepted", run, n)
		}
	}
}

func TestRunDueOrderBudgetAndPrune(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "h1", "fresh", "a.fresh.example")
	writeHosts(t, enum, "h1", "stale", "a.stale.example")
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if err := writeJSON(filepath.Join(out, "h1", "fresh", "meta.json"), Meta{CheckedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(out, "h1", "gone", "meta.json"), Meta{CheckedAt: now}); err != nil {
		t.Fatal(err)
	}
	dns := &fakeDNS{exact: map[string]Record{}}
	n, err := Run(context.Background(), Config{
		EnumDir: enum, OutDir: out, Every: 24 * time.Hour, ChunkHosts: 1,
		Resolve: dns.resolve, Now: func() time.Time { return now },
	})
	if err != nil || n != 1 {
		t.Fatalf("Run = %d, %v; want only the stale program", n, err)
	}
	if _, err := os.Stat(filepath.Join(out, "h1", "gone")); !os.IsNotExist(err) {
		t.Fatalf("snapshot of removed program kept: %v", err)
	}
	if m := readMetaFile(t, filepath.Join(out, "h1", "stale", "meta.json")); !m.CheckedAt.Equal(now) {
		t.Fatalf("stale meta = %+v", m)
	}
}

func TestIsWildcard(t *testing.T) {
	w := &wildcard{ips: map[string]bool{"1.1.1.1": true, "1.1.1.2": true}, cnames: map[string]bool{"lb.example": true}}
	cases := []struct {
		r    Record
		want bool
	}{
		{Record{A: []string{"1.1.1.1"}}, true},
		{Record{A: []string{"1.1.1.1", "8.8.8.8"}}, false},
		{Record{A: []string{"7.7.7.7"}, CNAME: []string{"x.example", "lb.example"}}, true},
		{Record{A: []string{"7.7.7.7"}, CNAME: []string{"other.example"}}, false},
	}
	for _, c := range cases {
		if got := isWildcard(c.r, w); got != c.want {
			t.Errorf("isWildcard(%+v) = %v, want %v", c.r, got, c.want)
		}
	}
	if isWildcard(Record{A: []string{"1.1.1.1"}}, nil) {
		t.Error("no wildcard zone must not flag")
	}
	if parent("example.com") != "" || parent("a.example.com") != "example.com" {
		t.Error("parent")
	}
}

func TestIsWildcardRotatingPoolCNAMEFirstAndAAAA(t *testing.T) {
	w := &wildcard{
		ips:    map[string]bool{"1.1.1.1": true, "1.1.1.2": true, "1.1.1.3": true},
		cnames: map[string]bool{"edge.example": true, "nlb-1.cloud.example": true},
	}
	cases := []struct {
		name string
		r    Record
		want bool
	}{
		// Rotating multi-IP pool: 3 of 4 IPs overlap the wildcard pool.
		{"rotating-pool", Record{A: []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.9"}}, true},
		// Only 1 of 3 IPs overlaps: must NOT flag.
		{"single-overlap-in-3", Record{A: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}}, false},
		// CNAME[0] matches wildcard even when downstream hop rotates to nlb-2.
		{"cname-first-hop", Record{A: []string{"7.7.7.7"}, CNAME: []string{"edge.example", "nlb-2.cloud.example"}}, true},
		// A matches wildcard even when AAAA was not seen in the probe.
		{"a-matches-extra-aaaa", Record{A: []string{"1.1.1.1"}, AAAA: []string{"2001:db8::1"}}, true},
		// Pure AAAA record matching wildcard pool.
		{"aaaa-only", Record{AAAA: []string{"2001:db8::1"}}, false},
	}
	for _, c := range cases {
		if got := isWildcard(c.r, w); got != c.want {
			t.Errorf("%s: isWildcard(%+v) = %v, want %v", c.name, c.r, got, c.want)
		}
	}
}

func TestRunExplicitSubzoneNotFlaggedByAncestorWildcard(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "h1", "p",
		"junk.example.com",
		"dev.api.example.com",
	)
	// *.example.com is a Cloudflare wildcard returning 104.18.41.194, while
	// *.api.example.com is NOT a wildcard (probes return NXDOMAIN) even though
	// dev.api.example.com shares the same Cloudflare edge IP.
	resolve := func(_ context.Context, hosts []string) (map[string]Record, error) {
		res := map[string]Record{}
		for _, h := range hosts {
			switch {
			case h == "junk.example.com" || h == "dev.api.example.com":
				res[h] = Record{Host: h, A: []string{"104.18.41.194"}}
			case strings.HasPrefix(h, "wc-") && strings.Count(h, ".") == 2 && strings.HasSuffix(h, ".example.com"):
				res[h] = Record{Host: h, A: []string{"104.18.41.194"}}
			}
		}
		return res, nil
	}
	if _, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Resolve: resolve}); err != nil {
		t.Fatal(err)
	}
	got := readLines(t, filepath.Join(out, "h1", "p", "resolved.txt"))
	if strings.Join(got, ",") != "dev.api.example.com" {
		t.Fatalf("resolved = %v, want dev.api.example.com kept", got)
	}
}

func TestRunResumesLargeProgramAcrossRuns(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "bc", "big", "a.big.example", "b.big.example", "c.big.example", "d.big.example", "e.big.example")
	writeHosts(t, enum, "bc", "small", "x.small.example")
	exact := map[string]Record{}
	for _, h := range []string{"a.big.example", "c.big.example", "d.big.example", "e.big.example", "x.small.example", "aa.big.example"} {
		exact[h] = Record{A: []string{"10.0.0.1"}}
	}
	dns := &fakeDNS{exact: exact}
	t0 := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)

	// Run 1 is stopped after its first chunk (a, b of the big program).
	ctx, cancel := context.WithCancel(context.Background())
	stopAfterChunk := func(c context.Context, hosts []string) (map[string]Record, error) {
		r, err := dns.resolve(c, hosts)
		if strings.HasPrefix(hosts[0], "wc-") { // wildcard probes end a chunk
			cancel()
		}
		return r, err
	}
	cfg := Config{EnumDir: enum, OutDir: out, ChunkHosts: 2, Every: 24 * time.Hour, Resolve: stopAfterChunk, Now: func() time.Time { return t0 }}
	if _, err := Run(ctx, cfg); err == nil {
		t.Fatal("run 1 should stop with the context error")
	}
	big := filepath.Join(out, "bc", "big")
	if _, err := store.ReadData(filepath.Join(big, "resolved.txt")); !os.IsNotExist(err) {
		t.Fatalf("unfinished program must not have a snapshot yet: %v", err)
	}
	raw, err := store.ReadData(filepath.Join(big, "progress.json"))
	if err != nil || !strings.Contains(string(raw), `"cursor": "b.big.example"`) {
		t.Fatalf("progress = %s, %v", raw, err)
	}
	if got := readRecords(filepath.Join(big, "partial.jsonl")); len(got) != 1 || got["a.big.example"].Host == "" {
		t.Fatalf("partial = %+v", got)
	}

	// Between runs enum adds a host before the cursor and drops one after it.
	writeHosts(t, enum, "bc", "big", "a.big.example", "aa.big.example", "b.big.example", "c.big.example", "e.big.example")
	t1 := t0.Add(6 * time.Hour)
	cfg.Resolve, cfg.Now = dns.resolve, func() time.Time { return t1 }
	n, err := Run(context.Background(), cfg)
	if err != nil || n != 2 {
		t.Fatalf("run 2 = %d, %v; want both programs finished", n, err)
	}
	if got := strings.Join(readLines(t, filepath.Join(big, "resolved.txt")), ","); got != "a.big.example,c.big.example,e.big.example" {
		t.Fatalf("resolved = %s", got)
	}
	m := readMetaFile(t, filepath.Join(big, "meta.json"))
	if !m.StartedAt.Equal(t0) || !m.CheckedAt.Equal(t1) || m.Hosts != 5 || m.Resolved != 3 {
		t.Fatalf("meta = %+v", m)
	}
	for _, name := range []string{"partial.jsonl", "progress.json"} {
		if _, err := store.ReadData(filepath.Join(big, name)); !os.IsNotExist(err) {
			t.Fatalf("%s left after the check finished: %v", name, err)
		}
	}
	// Run 3: nothing is due any more.
	if n, err := Run(context.Background(), cfg); err != nil || n != 0 {
		t.Fatalf("run 3 = %d, %v", n, err)
	}
}

func TestRunNestedHandles(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "intigriti", "Uphold/upholdcom", "api.uphold.example")
	writeHosts(t, enum, "intigriti", "acme/acmevdp", "www.acme.example")
	if err := writeJSON(filepath.Join(out, "intigriti", "gone", "oldprog", "meta.json"), Meta{CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	dns := &fakeDNS{exact: map[string]Record{"api.uphold.example": {A: []string{"1.2.3.4"}}}}
	n, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Platform: "intigriti", Resolve: dns.resolve})
	if err != nil || n != 2 {
		t.Fatalf("Run = %d, %v; want both nested programs", n, err)
	}
	if got := readLines(t, filepath.Join(out, "intigriti", "Uphold", "upholdcom", "resolved.txt")); len(got) != 1 || got[0] != "api.uphold.example" {
		t.Fatalf("resolved = %v", got)
	}
	if _, err := os.Stat(filepath.Join(out, "intigriti", "gone")); !os.IsNotExist(err) {
		t.Fatalf("pruned program's empty parent folder kept: %v", err)
	}
	// --handle takes the nested handle as written.
	if n, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Handle: "Uphold/upholdcom", Resolve: dns.resolve}); err != nil || n != 1 {
		t.Fatalf("Run --handle = %d, %v", n, err)
	}
}

func TestReadHostsSkipsRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hostnames.txt")
	content := "good.example.com\n████████\n███.example.com\nother.example.com\n"
	if err := store.WriteData(path, []byte(content)); err != nil {
		t.Fatal(err)
	}
	got, err := readHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "good.example.com,other.example.com" {
		t.Fatalf("readHosts = %v; want [good.example.com other.example.com]", got)
	}
}

// rotatingZone answers names under zone from a rotating list: the answer sets
// come in the order of answers, one per lookup of a random probe name.
func rotatingZone(zone string, exact map[string]Record, answers func(probe int) string) (ResolveFunc, *int) {
	probes := 0
	return func(_ context.Context, hosts []string) (map[string]Record, error) {
		out := map[string]Record{}
		for _, h := range hosts {
			if r, ok := exact[h]; ok {
				r.Host = h
				out[h] = r
			} else if strings.HasPrefix(h, "wc-") && strings.HasSuffix(h, "."+zone) {
				out[h] = Record{Host: h, A: []string{answers(probes)}}
				probes++
			}
		}
		return out, nil
	}, &probes
}

func TestRunProbesLargeWildcardZonesMore(t *testing.T) {
	// The zone gives a rare answer that the first three probes do not see.
	answers := func(i int) string {
		if i == 9 {
			return "9.9.9.2"
		}
		return "9.9.9.1"
	}
	run := func(t *testing.T, n int, rare string) ([]string, int) {
		root := t.TempDir()
		enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
		exact := map[string]Record{}
		var hosts []string
		for i := 0; i < n; i++ {
			h := fmt.Sprintf("t%03d.cdn.example", i)
			hosts = append(hosts, h)
			exact[h] = Record{A: []string{"9.9.9.1"}}
		}
		exact[hosts[0]] = Record{A: []string{rare}}
		writeHosts(t, enum, "h1", "p", hosts...)
		resolve, probes := rotatingZone("cdn.example", exact, answers)
		if _, err := Run(context.Background(), Config{EnumDir: enum, OutDir: out, Resolve: resolve}); err != nil {
			t.Fatal(err)
		}
		return readLines(t, filepath.Join(out, "h1", "p", "resolved.txt")), *probes
	}
	if got, n := run(t, 50, "9.9.9.2"); len(got) != 0 || n != 50 {
		t.Errorf("large zone: resolved = %v after %d probes; want none after 50", got, n)
	}
	if got, n := run(t, 250, "8.8.8.8"); strings.Join(got, ",") != "t000.cdn.example" || n != maxProbesPerZone {
		t.Errorf("real host: resolved = %v after %d probes; want it kept after %d", got, n, maxProbesPerZone)
	}
	if _, n := run(t, 50, "9.9.9.1"); n != probesPerZone {
		t.Errorf("explained zone got %d probes, want %d", n, probesPerZone)
	}
	if _, n := run(t, minHostsExtraProbes-1, "9.9.9.2"); n != probesPerZone {
		t.Errorf("small zone got %d probes, want %d", n, probesPerZone)
	}
}

func TestRunPoolsWildcardAnswersAcrossChunks(t *testing.T) {
	root := t.TempDir()
	enum, out := filepath.Join(root, "enum"), filepath.Join(root, "dns")
	writeHosts(t, enum, "h1", "p", "a.cdn.example", "b.cdn.example", "c.cdn.example", "d.cdn.example")
	exact := map[string]Record{
		"a.cdn.example": {A: []string{"9.9.9.2"}}, // only seen by chunk 2's probes
		"b.cdn.example": {A: []string{"8.8.8.8"}}, // a real host
		"c.cdn.example": {A: []string{"9.9.9.2"}},
		"d.cdn.example": {A: []string{"9.9.9.1"}}, // only seen by chunk 1's probes
	}
	resolve, _ := rotatingZone("cdn.example", exact, func(i int) string {
		if i < probesPerZone {
			return "9.9.9.1"
		}
		return "9.9.9.2"
	})
	// Stop after the first chunk, so the pool must survive in progress.json.
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Config{EnumDir: enum, OutDir: out, ChunkHosts: 2, Resolve: func(c context.Context, hosts []string) (map[string]Record, error) {
		if strings.HasPrefix(hosts[0], "wc-") {
			cancel()
		}
		return resolve(c, hosts)
	}}
	if _, err := Run(ctx, cfg); err == nil {
		t.Fatal("run 1 should stop with the context error")
	}
	dir := filepath.Join(out, "h1", "p")
	if p := readProgress(dir); p == nil || p.Wildcards["cdn.example"] == nil || !p.Wildcards["cdn.example"].ips["9.9.9.1"] {
		t.Fatalf("progress = %+v, want the wildcard answers saved", p)
	}
	cfg.Resolve = resolve
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(readLines(t, filepath.Join(dir, "resolved.txt")), ","); got != "b.cdn.example" {
		t.Fatalf("resolved = %s, want b.cdn.example", got)
	}
}

func TestMatchesWildcardAncestors(t *testing.T) {
	pool := func(ips ...string) *wildcard {
		w := newWildcard()
		for _, ip := range ips {
			w.ips[ip] = true
		}
		return w
	}
	wild := map[string]*wildcard{
		"x.example":     pool("1.1.1.1", "1.1.1.2"),
		"id.x.example":  pool("1.1.1.1"), // answered by *.x.example
		"own.x.example": pool("5.5.5.5"), // has a wildcard of its own
	}
	r := Record{A: []string{"1.1.1.2"}}
	for host, want := range map[string]bool{
		"account.id.x.example": true,
		"a.own.x.example":      false,
		"a.none.x.example":     false, // none.x.example has no wildcard
	} {
		if got := matchesWildcard(host, r, wild); got != want {
			t.Errorf("matchesWildcard(%s) = %v, want %v", host, got, want)
		}
	}
}
