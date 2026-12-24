package platform

import (
	"reflect"
	"testing"
)

func TestDetectAssetType(t *testing.T) {
	cases := []struct {
		category   string
		identifier string
		want       AssetType
	}{
		{"url", "example.com", AssetURL},
		{"website", "example.com", AssetURL},
		{"web", "example.com", AssetURL},
		{"web-application", "example.com", AssetURL},
		{"url", "*.example.com", AssetWildcard},
		{"wildcard", "*.example.com", AssetWildcard},
		{"api", "api.example.com", AssetAPI},
		{"android", "com.example.app", AssetAndroid},
		{"google_play", "com.example.app", AssetAndroid},
		{"google_play_app_id", "com.example.app", AssetAndroid},
		{"ios", "1234567890", AssetIOS},
		{"apple_store", "id1234567890", AssetIOS},
		{"apple_store_app_id", "id1234567890", AssetIOS},
		{"source_code", "github.com/foo/bar", AssetSource},
		{"hardware", "Model X", AssetHardware},
		{"device", "Router Y", AssetHardware},
		{"", "*.example.com", AssetWildcard},
		{"", "com.example.app", AssetAndroid},
		{"", "https://play.google.com/store/apps/details?id=com.foo", AssetAndroid},
		{"", "https://apps.apple.com/app/id123", AssetIOS},
		{"", "https://itunes.apple.com/app/id123", AssetIOS},
		{"", "example.app.apk", AssetAndroid},
		{"", "example.ipa", AssetIOS},
		{"", "https://example.com", AssetURL},
		{"", "example.com", AssetOther},
		{"URL", "https://apps.apple.com/us/app/foo/id123", AssetIOS},
		{"URL", "https://play.google.com/store/apps/details?id=com.foo", AssetAndroid},
		{"url", "https://itunes.apple.com/app/foo", AssetIOS},
		{"website", "https://apps.apple.com/in/app/id742", AssetIOS},
		{"web", "https://play.google.com/store/apps/details?id=com.bar", AssetAndroid},
		{"URL", "https://cms-foo.ipaasferrero.com/admin", AssetURL},
	}
	for _, c := range cases {
		got := DetectAssetType(c.category, c.identifier)
		if got != c.want {
			t.Errorf("DetectAssetType(%q, %q) = %s; want %s", c.category, c.identifier, got, c.want)
		}
	}
}

func TestNormalizeWildcard(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"  https://EXAMPLE.com/  ", "example.com"},
		{"http://Foo.com", "foo.com"},
		{"*.example.com", "*.example.com"},
		{"EXAMPLE.COM/path", "example.com/path"},
		{"  ", ""},
	}
	for _, c := range cases {
		got := NormalizeWildcard(c.in)
		if got != c.want {
			t.Errorf("NormalizeWildcard(%q) = %q; want %q", c.in, got, c.want)
		}
	}
}

func TestStripURLPath(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"example.com", "example.com"},
		{"example.com/foo", "example.com"},
		{"example.com:443/foo/bar", "example.com:443"},
		{"/just/path", ""},
		{"", ""},
	}
	for _, c := range cases {
		got := StripURLPath(c.in)
		if got != c.want {
			t.Errorf("StripURLPath(%q) = %q; want %q", c.in, got, c.want)
		}
	}
}

func TestFirstNonEmpty(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"", "  ", "foo", "bar"}, "foo"},
		{[]string{"  foo  ", "bar"}, "foo"},
		{[]string{"", "  ", ""}, ""},
		{[]string{}, ""},
		{nil, ""},
	}
	for i, c := range cases {
		got := FirstNonEmpty(c.in...)
		if got != c.want {
			t.Errorf("case %d FirstNonEmpty(%v) = %q; want %q", i, c.in, got, c.want)
		}
	}
}

func TestIsKnownPlatform(t *testing.T) {
	for _, p := range AllPlatforms {
		if !IsKnownPlatform(p.Key) {
			t.Errorf("AllPlatforms entry %q not recognized by IsKnownPlatform", p.Key)
		}
	}
	if IsKnownPlatform("not-a-platform") {
		t.Error("IsKnownPlatform should return false for unknown name")
	}
}

func TestSortPrograms(t *testing.T) {
	progs := []Program{
		{Platform: "bugcrowd", Handle: "Zeta", Scopes: nil},
		{Platform: "bugcrowd", Handle: "alpha", Scopes: []Scope{{Identifier: "b.com"}, {Identifier: "a.com"}}},
		{Platform: "hackerone", Handle: "X"},
	}
	SortPrograms(progs)
	if progs[0].Platform != "bugcrowd" || progs[0].Handle != "alpha" {
		t.Errorf("expected bugcrowd/alpha first, got %+v", progs[0])
	}
	if progs[1].Platform != "bugcrowd" || progs[1].Handle != "Zeta" {
		t.Errorf("expected bugcrowd/Zeta second, got %+v", progs[1])
	}
	if progs[0].Scopes[0].Identifier != "a.com" {
		t.Errorf("scopes not sorted: %+v", progs[0].Scopes)
	}
	if progs[2].Scopes == nil {
		t.Errorf("expected nil scopes normalized to []")
	}
}

func TestIsRedacted(t *testing.T) {
	if !IsRedacted("████████") {
		t.Fatal("expected full block string to be redacted")
	}
	if !IsRedacted("███.example.com") {
		t.Fatal("expected dotted block string to be redacted")
	}
	if IsRedacted("example.com") {
		t.Fatal("expected normal hostname not to be redacted")
	}
	if IsRedacted("") {
		t.Fatal("expected empty string not to be redacted")
	}
}

func TestHasOnlyRedactedScopes(t *testing.T) {
	cases := []struct {
		name   string
		scopes []Scope
		want   bool
	}{
		{"empty", nil, false},
		{"blank only", []Scope{{Identifier: "  "}}, true},
		{"all redacted", []Scope{{Identifier: "████"}, {Identifier: "██████"}}, true},
		{"blank and redacted", []Scope{{Identifier: "  "}, {Identifier: "████"}}, true},
		{"mixed", []Scope{{Identifier: "████"}, {Identifier: "example.com"}}, false},
		{"all normal", []Scope{{Identifier: "example.com"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasOnlyRedactedScopes(tc.scopes); got != tc.want {
				t.Fatalf("HasOnlyRedactedScopes() = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestPreserveScopes(t *testing.T) {
	prev := []Program{
		{
			Handle: "Redacted",
			Scopes: []Scope{
				{Identifier: "a.example.com", Type: AssetURL, Eligible: true},
				{Identifier: "  ", Type: AssetURL, Eligible: true},
				{Identifier: "████", Type: AssetURL, Eligible: true},
				{Identifier: "b.example.com", Type: AssetURL, Eligible: false},
			},
		},
		{
			Handle: "empty-paused",
			Scopes: []Scope{{Identifier: "c.example.com", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "empty-open",
			Scopes: []Scope{{Identifier: "cleared.example.com", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "prev-redacted",
			Scopes: []Scope{{Identifier: "████", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "fresh",
			Scopes: []Scope{{Identifier: "old.example.com", Type: AssetURL, Eligible: true}},
		},
	}
	next := []Program{
		{
			Handle: "redacted",
			Scopes: []Scope{{Identifier: "████████", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "empty-paused",
			Paused: true,
			Scopes: nil,
		},
		{
			Handle: "empty-open",
			Paused: false,
			Scopes: nil,
		},
		{
			Handle: "prev-redacted",
			Scopes: []Scope{{Identifier: "████", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "fresh",
			Scopes: []Scope{{Identifier: "new.example.com", Type: AssetURL, Eligible: true}},
		},
		{
			Handle: "brand-new",
			Scopes: nil,
		},
	}

	preserved := PreserveScopes(prev, next)
	wantPreserved := []string{"empty-paused", "redacted"}
	if !reflect.DeepEqual(preserved, wantPreserved) {
		t.Fatalf("preserved = %v; want %v", preserved, wantPreserved)
	}

	wantRedacted := []Scope{
		{Identifier: "a.example.com", Type: AssetURL, Eligible: true},
		{Identifier: "b.example.com", Type: AssetURL, Eligible: false},
	}
	if !reflect.DeepEqual(next[0].Scopes, wantRedacted) {
		t.Fatalf("next[0].Scopes = %+v; want %+v", next[0].Scopes, wantRedacted)
	}

	// Mutating next[0].Scopes must not mutate prev[0].Scopes.
	next[0].Scopes[0].Identifier = "mutated.example.com"
	if prev[0].Scopes[0].Identifier != "a.example.com" {
		t.Fatalf("prev slice was aliased and mutated: %+v", prev[0].Scopes)
	}

	wantEmptyPaused := []Scope{{Identifier: "c.example.com", Type: AssetURL, Eligible: true}}
	if !reflect.DeepEqual(next[1].Scopes, wantEmptyPaused) {
		t.Fatalf("next[1].Scopes = %+v; want %+v", next[1].Scopes, wantEmptyPaused)
	}
	if len(next[2].Scopes) != 0 {
		t.Fatalf("expected unpaused empty program not to preserve scopes, got %+v", next[2].Scopes)
	}
	if !HasOnlyRedactedScopes(next[3].Scopes) {
		t.Fatalf("expected prev-redacted to remain redacted, got %+v", next[3].Scopes)
	}
	if next[4].Scopes[0].Identifier != "new.example.com" {
		t.Fatalf("expected fresh program scopes unchanged, got %+v", next[4].Scopes)
	}
	if len(next[5].Scopes) != 0 {
		t.Fatalf("expected brand-new program scopes empty, got %+v", next[5].Scopes)
	}
}
