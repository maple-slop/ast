package tools

import (
	"encoding/json"
	"testing"
)

func TestSubfinderCollectSourcesResult(t *testing.T) {
	var result SubfinderResult
	if err := json.Unmarshal([]byte(`{"host":"api.example.com","input":"example.com","sources":["crtsh","alienvault"]}`), &result); err != nil {
		t.Fatal(err)
	}
	if result.Host != "api.example.com" || len(result.Sources) != 2 || result.Sources[0] != "crtsh" {
		t.Fatalf("unexpected collected sources: %+v", result)
	}
}
