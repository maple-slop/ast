package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/store"
)

func wildcardProgram(handle string, roots ...string) platform.Program {
	p := platform.Program{Platform: "hackerone", Handle: handle}
	for _, r := range roots {
		p.Scopes = append(p.Scopes, platform.Scope{Identifier: "*." + r, Type: platform.AssetWildcard, Eligible: true})
	}
	return p
}

func writeTestMeta(t *testing.T, dir string, meta ProgramMeta) {
	t.Helper()
	path := filepath.Join(dir, meta.Platform, meta.Handle, "meta.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(meta)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlanWork(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	ago := func(h int) *time.Time { v := now.Add(-time.Duration(h) * time.Hour); return &v }

	// fresh: scanned 1h ago, all wildcards deep-scanned 1h ago -> not due.
	writeTestMeta(t, dir, ProgramMeta{Platform: "hackerone", Handle: "fresh", LastScan: ago(1),
		DeepScanned: map[string]time.Time{"fresh.com": *ago(1)}})
	// stale: scan due (100h old).
	writeTestMeta(t, dir, ProgramMeta{Platform: "hackerone", Handle: "stale", LastScan: ago(100),
		DeepScanned: map[string]time.Time{"stale.com": *ago(1)}})
	// big: scan not due, three wildcards, one deep-scanned recently, one long ago, one never.
	writeTestMeta(t, dir, ProgramMeta{Platform: "hackerone", Handle: "big", LastScan: ago(1),
		DeepScanned: map[string]time.Time{"a.com": *ago(1), "b.com": *ago(500)}})
	// "new" has no meta at all.

	progs := []platform.Program{
		wildcardProgram("fresh", "fresh.com"),
		wildcardProgram("big", "a.com", "b.com", "c.com"),
		wildcardProgram("stale", "stale.com"),
		wildcardProgram("new", "new.com"),
		{Platform: "hackerone", Handle: "empty"},
	}
	got := PlanWork(dir, progs, PlanOptions{Now: now, ScanEvery: 48 * time.Hour, Deep: true, DeepEvery: 336 * time.Hour, MaxDeepRoots: 1})

	var summary []string
	for _, w := range got {
		summary = append(summary, w.Program.Handle+":"+strings.Join(w.DeepRoots, ","))
	}
	// Scan-due first (never-scanned before older), then deep-only. big's
	// never-scanned c.com comes before b.com, capped to one root.
	want := []string{"new:new.com", "stale:", "big:c.com"}
	if !reflect.DeepEqual(summary, want) {
		t.Fatalf("plan = %v, want %v", summary, want)
	}

	// Zero intervals mean everything is due, without deep planning when off.
	got = PlanWork(dir, progs, PlanOptions{Now: now})
	if len(got) != 4 || got[0].DeepRoots != nil {
		t.Fatalf("unexpected plan with zero intervals: %+v", got)
	}
}

func TestMarkScannedAndPermutations(t *testing.T) {
	dir := t.TempDir()
	writeTestMeta(t, dir, ProgramMeta{Platform: "p", Handle: "h", Wildcards: []string{"a.com", "b.com"}})
	pdir := filepath.Join(dir, "p", "h")
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)

	if err := markScanned(pdir, now, false, []string{"a.com"}); err != nil {
		t.Fatal(err)
	}
	meta := readMeta(filepath.Join(pdir, "meta.json"))
	if meta.LastScan != nil || !meta.DeepScanned["a.com"].Equal(now) {
		t.Fatalf("failed scan should only record deep roots: %+v", meta)
	}
	if err := markScanned(pdir, now, true, nil); err != nil {
		t.Fatal(err)
	}
	if meta = readMeta(filepath.Join(pdir, "meta.json")); meta.LastScan == nil || !meta.LastScan.Equal(now) {
		t.Fatalf("last_scan not recorded: %+v", meta)
	}

	perm := filepath.Join(pdir, "permutations.txt")
	os.WriteFile(perm, []byte("old.a.com\nkeep.b.com\nnowreal.b.com\n"), 0o644)
	if err := updatePermutations(perm, []string{"a.com"}, []string{"new.a.com"}, []string{"nowreal.b.com"}); err != nil {
		t.Fatal(err)
	}
	data, _ := store.ReadData(perm)
	if got := strings.Fields(string(data)); !reflect.DeepEqual(got, []string{"keep.b.com", "new.a.com"}) {
		t.Fatalf("permutations = %v", got)
	}
}
