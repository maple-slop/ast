package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/maple-slop/assets/internal/platform"
)

func TestWriteIfChangedSkipsWhenIdentical(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	content := []byte("hello world\n")
	if err := WriteIfChanged(path, content); err != nil {
		t.Fatal(err)
	}
	info1, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteIfChanged(path, content); err != nil {
		t.Fatal(err)
	}
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info1.ModTime().Equal(info2.ModTime()) {
		t.Errorf("expected ModTime unchanged on identical write")
	}
}

func TestWriteIfChangedRewritesWhenDifferent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := WriteIfChanged(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WriteIfChanged(path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Errorf("expected %q, got %q", "second", got)
	}
}

func TestWriteIfChangedCreatesParent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := WriteIfChanged(path, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("expected file created, got %v", err)
	}
}

func TestWriteAggregatesAndIndexFilterRedacted(t *testing.T) {
	st := New(t.TempDir())
	all := map[string][]platform.Program{
		"bugcrowd": {
			{
				Platform: "bugcrowd",
				Handle:   "open-prog",
				Scopes: []platform.Scope{
					{Identifier: "https://app.example.com/login", Type: platform.AssetURL, Eligible: true},
					{Identifier: "████████████████", Type: platform.AssetURL, Eligible: true},
					{Identifier: "████████", Type: platform.AssetAPI, Eligible: true},
					{Identifier: "████████", Type: platform.AssetAndroid, Eligible: true},
					{Identifier: "████████", Type: platform.AssetIOS, Eligible: true},
					{Identifier: "*.example.com", Type: platform.AssetWildcard, Eligible: true},
					{Identifier: "███.example.com", Type: platform.AssetWildcard, Eligible: true},
				},
			},
			{
				Platform: "bugcrowd",
				Handle:   "paused-prog",
				Paused:   true,
				Scopes: []platform.Scope{
					{Identifier: "paused.example.com", Type: platform.AssetURL, Eligible: true},
				},
			},
		},
	}

	if err := st.WriteAggregates(all); err != nil {
		t.Fatal(err)
	}
	if raw, err := ReadData(filepath.Join(st.AggregatesDir(), "domains.txt")); err != nil || string(raw) != "app.example.com\n" {
		t.Fatalf("domains.txt = %q, err = %v; want %q", string(raw), err, "app.example.com\n")
	}
	if raw, err := ReadData(filepath.Join(st.AggregatesDir(), "wildcards.txt")); err != nil || string(raw) != "*.example.com\n" {
		t.Fatalf("wildcards.txt = %q, err = %v; want %q", string(raw), err, "*.example.com\n")
	}
	for _, name := range []string{"api.txt", "android.txt", "ios.txt"} {
		if raw, err := ReadData(filepath.Join(st.AggregatesDir(), name)); err != nil || string(raw) != "" {
			t.Fatalf("%s = %q, err = %v; want empty", name, string(raw), err)
		}
	}

	if err := st.WriteIndex(all); err != nil {
		t.Fatal(err)
	}
	idx, err := st.ReadIndex()
	if err != nil {
		t.Fatal(err)
	}
	if idx.Counts["bugcrowd"] != 2 || idx.Total != 2 {
		t.Fatalf("counts = %+v; want bugcrowd=2 total=2", idx)
	}
	if idx.Scopes["bugcrowd"] != 3 || idx.TotalScopes != 3 {
		t.Fatalf("scopes = %+v; want bugcrowd=3 total=3", idx)
	}
}
