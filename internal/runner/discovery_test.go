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
	}
	current := []Discovery{{Host: "a.example.com", Source: "subfinder:crtsh", Input: "example.com"}}
	previous := []string{"a.example.com", "b.example.com", "guess.example.com", "real.example.com", "old.example.com"}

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
