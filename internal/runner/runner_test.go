package runner

import (
	"reflect"
	"strings"
	"testing"

	"github.com/maple-slop/assets/internal/platform"
)

func TestExtractTargets(t *testing.T) {
	prog := platform.Program{
		Scopes: []platform.Scope{
			{Identifier: "*.foo.com", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "https://*.extra.com/", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "*.foo.com", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "https://api.foo.com/v1", Type: platform.AssetAPI, Eligible: true},
			{Identifier: "https://bar.com/path", Type: platform.AssetURL, Eligible: true},
			{Identifier: "*.skipme.com", Type: platform.AssetWildcard, Eligible: false},
			{Identifier: "com.example.app", Type: platform.AssetAndroid, Eligible: true},
			{Identifier: "id12345", Type: platform.AssetIOS, Eligible: true},
			{Identifier: "weird stuff with spaces", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: " ", Type: platform.AssetURL, Eligible: true},
			{Identifier: "", Type: platform.AssetURL, Eligible: true},
			{Identifier: "████████████████", Type: platform.AssetURL, Eligible: true},
			{Identifier: "https://████████.example.com/", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "API", Type: platform.AssetURL, Eligible: true},
			{Identifier: "Gardener", Type: platform.AssetAPI, Eligible: true},
			{Identifier: "https://bugcrowd-pam-###.oktapreview.com", Type: platform.AssetURL, Eligible: true},
			{Identifier: "*.abb", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "https://*.aws/*", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "singlelabel", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "_dmarc.example.com", Type: platform.AssetURL, Eligible: true},
			{Identifier: "52.44.176.187", Type: platform.AssetURL, Eligible: true},
			{Identifier: "-a.example.com", Type: platform.AssetURL, Eligible: true},
			{Identifier: "a-.example.com", Type: platform.AssetURL, Eligible: true},
			{Identifier: "a..example.com", Type: platform.AssetURL, Eligible: true},
			{Identifier: "*.*.example.com", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: "foo*.example.com", Type: platform.AssetWildcard, Eligible: true},
			{Identifier: strings.Repeat("a", 64) + ".example.com", Type: platform.AssetURL, Eligible: true},
		},
	}
	got := ExtractTargets(prog)
	wantWildcards := []string{"abb", "aws", "extra.com", "foo.com"}
	wantHosts := []string{"52.44.176.187", "_dmarc.example.com", "api.foo.com", "bar.com"}
	if !reflect.DeepEqual(got.Wildcards, wantWildcards) {
		t.Errorf("Wildcards = %v; want %v", got.Wildcards, wantWildcards)
	}
	if !reflect.DeepEqual(got.DirectHosts, wantHosts) {
		t.Errorf("DirectHosts = %v; want %v", got.DirectHosts, wantHosts)
	}
}

func TestExtractTargetsEmpty(t *testing.T) {
	if got := ExtractTargets(platform.Program{}); !got.IsEmpty() {
		t.Errorf("expected empty, got %+v", got)
	}
}

func TestUniqueSortedLower(t *testing.T) {
	in := []string{"Foo.com", "foo.com", "  BAR.com  ", "bar.com", "", "  "}
	got := uniqueSortedLower(in)
	want := []string{"bar.com", "foo.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("uniqueSortedLower = %v; want %v", got, want)
	}
}

func TestTLSTargetsFromHosts(t *testing.T) {
	got := tlsTargetsFromHosts([]string{"a.com", "b.com"})
	want := []string{"a.com:443", "b.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tlsTargetsFromHosts = %v; want %v", got, want)
	}
}
