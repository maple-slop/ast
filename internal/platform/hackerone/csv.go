package hackerone

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/maple-slop/assets/internal/platform"
)

// HackerOne CSV export filenames look like:
//
//	scopes_for_<handle>_at_2026-12-16_17_58_04_UTC.csv
var csvFilenameRe = regexp.MustCompile(`^scopes_for_(.+)_at_(\d{4}-\d{2}-\d{2}_\d{2}_\d{2}_\d{2})_UTC\.csv$`)

const csvTimestampLayout = "2006-01-02_15_04_05"

// ImportCSVOptions controls how HackerOne scope CSV files are imported.
type ImportCSVOptions struct {
	// Platform overrides the Program.Platform field (defaults to "hackerone").
	Platform string
	// Private marks imported programs with Program.Private = true.
	Private bool
}

type csvCandidate struct {
	path      string
	handle    string
	fetchedAt time.Time
}

// ImportCSVDir reads all HackerOne scope CSV exports in dir and converts them
// into platform.Program entries. When multiple timestamped exports exist for
// the same handle, the newest export wins.
func ImportCSVDir(dir string, opt ImportCSVOptions) ([]platform.Program, error) {
	if opt.Platform == "" {
		opt.Platform = name
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read csv dir %s: %w", dir, err)
	}

	latest := make(map[string]csvCandidate)
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		handle, fetchedAt, err := parseCSVFilename(entry.Name(), path)
		if err != nil {
			return nil, err
		}
		cand := csvCandidate{path: path, handle: handle, fetchedAt: fetchedAt}
		if prev, exists := latest[handle]; exists {
			if cand.fetchedAt.After(prev.fetchedAt) || (cand.fetchedAt.Equal(prev.fetchedAt) && cand.path > prev.path) {
				log.Warn().Str("handle", handle).Str("skipped", filepath.Base(prev.path)).Str("kept", filepath.Base(cand.path)).Msg("duplicate csv export for handle; using newer file")
				latest[handle] = cand
			} else {
				log.Warn().Str("handle", handle).Str("skipped", filepath.Base(cand.path)).Str("kept", filepath.Base(prev.path)).Msg("duplicate csv export for handle; keeping newer file")
			}
			continue
		}
		latest[handle] = cand
	}

	if len(latest) == 0 {
		return nil, fmt.Errorf("no .csv files found in %s", dir)
	}

	handles := make([]string, 0, len(latest))
	for h := range latest {
		handles = append(handles, h)
	}
	sort.Strings(handles)

	programs := make([]platform.Program, 0, len(handles))
	for _, h := range handles {
		cand := latest[h]
		prog, err := ParseScopeCSV(cand.path, cand.handle, cand.fetchedAt, opt)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", cand.path, err)
		}
		programs = append(programs, prog)
	}
	platform.SortPrograms(programs)
	return programs, nil
}

func parseCSVFilename(filename, fullPath string) (string, time.Time, error) {
	if m := csvFilenameRe.FindStringSubmatch(filename); m != nil {
		ts, err := time.ParseInLocation(csvTimestampLayout, m[2], time.UTC)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("parse timestamp in %s: %w", filename, err)
		}
		return strings.TrimSpace(m[1]), ts, nil
	}
	info, err := os.Stat(fullPath)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("stat %s: %w", fullPath, err)
	}
	handle := strings.TrimSpace(strings.TrimSuffix(filename, filepath.Ext(filename)))
	if handle == "" {
		return "", time.Time{}, fmt.Errorf("empty handle derived from %s", filename)
	}
	return handle, info.ModTime().UTC(), nil
}

// ParseScopeCSV parses a single HackerOne structured-scope CSV file into a Program.
func ParseScopeCSV(path, handle string, fetchedAt time.Time, opt ImportCSVOptions) (platform.Program, error) {
	if opt.Platform == "" {
		opt.Platform = name
	}
	f, err := os.Open(path)
	if err != nil {
		return platform.Program{}, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.LazyQuotes = true

	header, err := r.Read()
	if err != nil {
		return platform.Program{}, fmt.Errorf("read header: %w", err)
	}
	cols := make(map[string]int, len(header))
	for i, col := range header {
		key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(col, "\ufeff")))
		if key != "" {
			cols[key] = i
		}
	}
	if _, ok := cols["identifier"]; !ok {
		return platform.Program{}, fmt.Errorf("missing required column %q", "identifier")
	}

	get := func(row []string, key string) string {
		idx, ok := cols[key]
		if !ok || idx >= len(row) {
			return ""
		}
		return row[idx]
	}

	prog := platform.Program{
		Platform:  opt.Platform,
		Handle:    handle,
		Name:      handle,
		URL:       "https://hackerone.com/" + handle,
		Private:   opt.Private,
		Scopes:    []platform.Scope{},
		FetchedAt: fetchedAt.UTC(),
	}

	hasBountyCol := false
	_, hasBountyCol = cols["eligible_for_bounty"]
	_, hasSubCol := cols["eligible_for_submission"]

	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return platform.Program{}, fmt.Errorf("read row: %w", err)
		}
		identifier := strings.TrimSpace(get(row, "identifier"))
		if identifier == "" {
			continue
		}

		eligibleSub := true
		if hasSubCol {
			eligibleSub = parseCSVBool(get(row, "eligible_for_submission"))
		}

		sc := platform.Scope{
			Identifier:  identifier,
			Type:        platform.DetectAssetType(get(row, "asset_type"), identifier),
			Eligible:    eligibleSub,
			MaxSeverity: strings.TrimSpace(get(row, "max_severity")),
			Description: strings.TrimSpace(get(row, "instruction")),
		}
		if hasBountyCol {
			bounty := parseCSVBool(get(row, "eligible_for_bounty"))
			sc.EligibleForBounty = &bounty
			if bounty {
				prog.OffersBounty = true
			}
		}
		prog.Scopes = append(prog.Scopes, sc)
	}

	return prog, nil
}

func parseCSVBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes":
		return true
	default:
		return false
	}
}
