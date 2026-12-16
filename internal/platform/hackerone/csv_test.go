package hackerone

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maple-slop/assets/internal/platform"
)

func TestImportCSVDir(t *testing.T) {
	dir := t.TempDir()

	// Older and newer exports for the same handle; newer should win.
	oldCSV := "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n" +
		"old.example.com,URL,\"\",true,true,critical\n"
	newCSV := "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n" +
		"*.example.com,WILDCARD,\"Main wildcard\",true,true,critical\n" +
		"nopay.example.com,URL,\"Multi\nline\",false,true,critical\n" +
		"oos.example.com,URL,\"\",false,false,none\n" +
		"com.example.app,GOOGLE_PLAY_APP_ID,\"\",true,true,high\n"

	if err := os.WriteFile(filepath.Join(dir, "scopes_for_acme_corp_at_2026-01-01_00_00_00_UTC.csv"), []byte(oldCSV), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scopes_for_acme_corp_at_2026-12-16_17_58_04_UTC.csv"), []byte(newCSV), 0o644); err != nil {
		t.Fatal(err)
	}
	// Fallback filename without HackerOne timestamp prefix.
	plainCSV := "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n" +
		"api.beta.test,API,\"\",false,true,low\n"
	if err := os.WriteFile(filepath.Join(dir, "beta_prog.csv"), []byte(plainCSV), 0o644); err != nil {
		t.Fatal(err)
	}
	// Non-CSV files should be ignored.
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("ignore me"), 0o644); err != nil {
		t.Fatal(err)
	}

	progs, err := ImportCSVDir(dir, ImportCSVOptions{Private: true})
	if err != nil {
		t.Fatalf("ImportCSVDir: %v", err)
	}
	if len(progs) != 2 {
		t.Fatalf("got %d programs, want 2", len(progs))
	}

	acme := progs[0]
	if acme.Handle != "acme_corp" || acme.Platform != "hackerone" || !acme.Private || !acme.OffersBounty {
		t.Fatalf("unexpected acme program metadata: %+v", acme)
	}
	wantTS := time.Date(2026, 12, 16, 17, 58, 4, 0, time.UTC)
	if !acme.FetchedAt.Equal(wantTS) {
		t.Errorf("FetchedAt = %v, want %v", acme.FetchedAt, wantTS)
	}
	if len(acme.Scopes) != 4 {
		t.Fatalf("acme scopes = %d, want 4", len(acme.Scopes))
	}

	byID := map[string]platform.Scope{}
	for _, sc := range acme.Scopes {
		byID[sc.Identifier] = sc
	}
	if sc := byID["*.example.com"]; sc.Type != platform.AssetWildcard || !sc.Eligible || sc.EligibleForBounty == nil || !*sc.EligibleForBounty {
		t.Errorf("unexpected wildcard scope: %+v", sc)
	}
	if sc := byID["nopay.example.com"]; sc.Type != platform.AssetURL || !sc.Eligible || sc.EligibleForBounty == nil || *sc.EligibleForBounty {
		t.Errorf("unexpected nopay scope: %+v", sc)
	}
	if sc := byID["oos.example.com"]; sc.Eligible {
		t.Errorf("expected oos.example.com ineligible: %+v", sc)
	}
	if sc := byID["com.example.app"]; sc.Type != platform.AssetAndroid {
		t.Errorf("expected android asset type: %+v", sc)
	}

	beta := progs[1]
	if beta.Handle != "beta_prog" || beta.OffersBounty || !beta.Private {
		t.Errorf("unexpected beta program: %+v", beta)
	}
}

func TestImportCSVDirEmptyFails(t *testing.T) {
	if _, err := ImportCSVDir(t.TempDir(), ImportCSVOptions{}); err == nil {
		t.Fatal("expected error for empty csv dir")
	}
}
