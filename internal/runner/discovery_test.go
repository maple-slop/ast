package runner

import (
	"reflect"
	"testing"
)

func TestCleanPriorEvidence(t *testing.T) {
	prior := []Discovery{
		{Host: "a.example.com", Source: "subfinder:unknown", Input: "example.com"},
		{Host: "b.example.com", Source: "subfinder:unknown", Input: "example.com"},
		{Host: "guess.example.com", Source: "alterx", Input: "example.com"},
		{Host: "real.example.com", Source: "alterx", Input: "example.com"},
		{Host: "real.example.com", Source: "amass", Input: "example.com"},
		{Host: "████████████", Source: "scope", Input: "████████████"},
		{Host: "leak.example.com", Source: "scope", Input: "████.example.com"},
		{Host: "b.example.com", Source: "subfinder:crtsh", Input: "████.example.com"},
	}
	current := []Discovery{{Host: "a.example.com", Source: "subfinder:crtsh", Input: "example.com"}}
	previous := []string{"a.example.com", "b.example.com", "guess.example.com", "real.example.com", "old.example.com", "████████████", "leak.example.com"}

	kept, hosts := cleanPriorEvidence(prior, current, previous)

	wantHosts := []string{"a.example.com", "b.example.com", "real.example.com", "old.example.com"}
	if !reflect.DeepEqual(hosts, wantHosts) {
		t.Fatalf("hosts = %v, want %v", hosts, wantHosts)
	}
	wantKept := []Discovery{
		{Host: "b.example.com", Source: "subfinder:unknown", Input: "example.com"},
		{Host: "real.example.com", Source: "amass", Input: "example.com"},
		{Host: "old.example.com", Source: "previous"},
	}
	if !reflect.DeepEqual(kept, wantKept) {
		t.Fatalf("kept = %v, want %v", kept, wantKept)
	}
}

func TestNormalizeDiscoveredHostRejectsRedacted(t *testing.T) {
	if got := normalizeDiscoveredHost("████████"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	if got := normalizeDiscoveredHost("███.example.com"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	if got := normalizeDiscoveredHost("API.Example.COM."); got != "api.example.com" {
		t.Fatalf("got %q, want api.example.com", got)
	}
}
