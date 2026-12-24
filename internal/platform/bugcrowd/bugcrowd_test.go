package bugcrowd

import (
	"encoding/json"
	"testing"
)

func TestIsPausedBrief(t *testing.T) {
	cases := []struct {
		name  string
		brief briefResp
		want  bool
	}{
		{
			name: "active in_progress",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "in_progress"
				b.StatusLabel = "In progress"
				return b
			}(),
			want: false,
		},
		{
			name: "state in_progress_paused",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "in_progress_paused"
				return b
			}(),
			want: true,
		},
		{
			name: "state suspended",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "suspended"
				return b
			}(),
			want: true,
		},
		{
			name: "statusLabel paused",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "in_progress"
				b.StatusLabel = "In progress paused"
				return b
			}(),
			want: true,
		},
		{
			name: "pausedReason non-empty",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "in_progress"
				b.PausedReason = "Temporarily paused."
				return b
			}(),
			want: true,
		},
		{
			name: "redacted scopes alone do not mark paused",
			brief: func() briefResp {
				var b briefResp
				b.Data.Engagement.State = "in_progress"
				b.StatusLabel = "In progress"
				b.Data.Scope = []scopeGroup{{
					InScope: true,
					Targets: []target{{URI: "████████████████"}},
				}}
				return b
			}(),
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPausedBrief(tc.brief); got != tc.want {
				t.Fatalf("isPausedBrief() = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestBriefProgramName(t *testing.T) {
	if got := briefProgramName("Real Name", "Fallback"); got != "Real Name" {
		t.Fatalf("got %q; want Real Name", got)
	}
	if got := briefProgramName("████████", "Fallback"); got != "Fallback" {
		t.Fatalf("got %q; want Fallback", got)
	}
	if got := briefProgramName("   ", "Fallback"); got != "Fallback" {
		t.Fatalf("got %q; want Fallback", got)
	}
}

func TestBriefRespUnmarshal(t *testing.T) {
	activeJSON := `{
		"data": {
			"brief": {"name": "Active Program"},
			"engagement": {"state": "in_progress"}
		},
		"statusLabel": "In progress",
		"pausedReason": null
	}`
	var active briefResp
	if err := json.Unmarshal([]byte(activeJSON), &active); err != nil {
		t.Fatalf("unmarshal active: %v", err)
	}
	if isPausedBrief(active) {
		t.Fatalf("expected active brief not paused: %+v", active)
	}
	if got := briefProgramName(active.Data.Brief.Name, "Fallback"); got != "Active Program" {
		t.Fatalf("active name = %q; want Active Program", got)
	}

	pausedJSON := `{
		"data": {
			"brief": {"name": "████████████"},
			"engagement": {"state": "in_progress_paused"}
		},
		"statusLabel": "In progress paused",
		"pausedReason": "Temporarily paused."
	}`
	var paused briefResp
	if err := json.Unmarshal([]byte(pausedJSON), &paused); err != nil {
		t.Fatalf("unmarshal paused: %v", err)
	}
	if !isPausedBrief(paused) {
		t.Fatalf("expected paused brief to be paused: %+v", paused)
	}
	if got := briefProgramName(paused.Data.Brief.Name, "Fallback"); got != "Fallback" {
		t.Fatalf("paused name = %q; want Fallback", got)
	}
}
