package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDataRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "hostnames.txt")

	// Plain legacy file is readable, and replaced by .zst on write.
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, []byte("legacy\n"), 0o644)
	if got, err := ReadData(path); err != nil || string(got) != "legacy\n" {
		t.Fatalf("legacy read = %q, %v", got, err)
	}
	content := bytes.Repeat([]byte("a.example.com\nb.example.com\n"), 100)
	if err := WriteData(path, content); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("plain copy not removed: %v", err)
	}
	first, _ := os.ReadFile(path + ".zst")
	if len(first) >= len(content) {
		t.Fatalf("not compressed: %d >= %d", len(first), len(content))
	}
	if got, err := ReadData(path); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("round trip failed: %v", err)
	}

	// Same content: file untouched; output is deterministic.
	st1, _ := os.Stat(path + ".zst")
	if err := WriteData(path, content); err != nil {
		t.Fatal(err)
	}
	st2, _ := os.Stat(path + ".zst")
	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatal("unchanged content rewrote the file")
	}
	if !bytes.Equal(Compress(content), first) {
		t.Fatal("compression is not deterministic")
	}

	if err := RemoveData(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadData(path); !os.IsNotExist(err) {
		t.Fatalf("expected not-exist after remove, got %v", err)
	}
}
