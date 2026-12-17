// Package dnscheck takes a DNS snapshot of every program's enumerated
// hostnames (results/enum/<platform>/<handle>/hostnames.txt) and writes, per
// program, the hosts that resolved and whether each answer is a wildcard
// answer. It never changes the enum data.
//
// Output, under results/dns/<platform>/<handle>/:
//
//	dns.jsonl     one record per resolving host: A, AAAA, CNAME chain, wildcard flag
//	resolved.txt  resolving hosts whose answer is not the zone's wildcard answer
//	meta.json     when the snapshot was taken and its counts
//
// A program with more hosts than fit in one chunk is checked over several
// chunks, and runs: until its check is done, partial.jsonl and progress.json
// in the same folder hold what is done so far, and the previous snapshot
// stays in place.
package dnscheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/maple-slop/assets/internal/store"
	"github.com/maple-slop/assets/internal/tools"
)

// Record is one resolving host in dns.jsonl.
type Record struct {
	Host     string   `json:"host"`
	A        []string `json:"a,omitempty"`
	AAAA     []string `json:"aaaa,omitempty"`
	CNAME    []string `json:"cname,omitempty"`
	Wildcard bool     `json:"wildcard,omitempty"`
}

// Meta is a program's meta.json.
type Meta struct {
	CheckedAt time.Time `json:"checked_at"`
	// StartedAt is when the check began; earlier than CheckedAt when the
	// check was spread over several runs.
	StartedAt time.Time `json:"started_at"`
	Hosts     int       `json:"hosts"`
	Resolved  int       `json:"resolved"`
	Wildcard  int       `json:"wildcard"`
	// Held counts consecutive runs whose result was not written because far
	// fewer hosts resolved than last time (see heldBack).
	Held int `json:"held,omitempty"`
}

// ResolveFunc resolves hosts and returns the ones that have an A or AAAA
// answer, keyed by host. Hosts missing from the result did not resolve (or
// the lookup failed).
type ResolveFunc func(ctx context.Context, hosts []string) (map[string]Record, error)

type Config struct {
	EnumDir string
	OutDir  string
	// Platform and Handle limit the run; empty means all.
	Platform string
	Handle   string
	// Every skips programs checked more recently than this (0 = always due).
	Every time.Duration
	// Budget stops starting new chunks after this long (0 = no limit).
	Budget time.Duration
	// ChunkHosts is how many hosts one resolver run checks; results are
	// written after each run.
	ChunkHosts int
	Resolve    ResolveFunc
	Now        func() time.Time
}

// Progress is a program's progress.json while its check is spread over
// several chunks, possibly in different runs. Hosts are checked in sorted
// order; Cursor is the last host done. Records found so far are kept in
// partial.jsonl until the last host is done.
type Progress struct {
	StartedAt time.Time `json:"started_at"`
	Cursor    string    `json:"cursor"`
}

type program struct {
	platform, dir string
	meta          Meta
	never         bool
	progress      *Progress
}

func (p program) key() string { return p.platform + "/" + p.dir }

// slice is the part of one program's hosts that a chunk checks.
type slice struct {
	prog    program
	hosts   []string // the hosts this chunk checks, sorted
	all     []string // the program's whole host list, sorted
	started time.Time
	partial bool // earlier parts of this check are in partial.jsonl
	last    bool // this slice finishes the program's check
}

// Run checks every due program, stalest first, and returns how many programs
// it finished. A program larger than a chunk is checked over several chunks;
// when the budget runs out midway, the next run carries on where it stopped.
func Run(ctx context.Context, cfg Config) (int, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ChunkHosts <= 0 {
		cfg.ChunkHosts = 20000
	}
	start := cfg.Now()
	progs, err := listPrograms(cfg)
	if err != nil {
		return 0, err
	}
	if err := pruneGone(cfg, progs); err != nil {
		return 0, err
	}
	var due []program
	for _, p := range progs {
		if p.progress != nil || p.never || cfg.Every <= 0 || start.Sub(p.meta.CheckedAt) >= cfg.Every {
			due = append(due, p)
		}
	}
	// Unfinished checks first, then programs never checked, then the stalest.
	rank := func(p program) int {
		switch {
		case p.progress != nil:
			return 0
		case p.never:
			return 1
		}
		return 2
	}
	sort.SliceStable(due, func(i, j int) bool {
		if ri, rj := rank(due[i]), rank(due[j]); ri != rj {
			return ri < rj
		}
		return due[i].meta.CheckedAt.Before(due[j].meta.CheckedAt)
	})
	log.Info().Int("programs", len(progs)).Int("due", len(due)).Dur("budget", cfg.Budget).Msg("dns start")

	written := 0
	for i := 0; i < len(due); {
		if cfg.Budget > 0 && cfg.Now().Sub(start) >= cfg.Budget {
			log.Warn().Int("left", len(due)-i).Msg("time budget reached, not starting more chunks")
			break
		}
		if err := ctx.Err(); err != nil {
			return written, err
		}
		// Fill a chunk with the next hosts of the due programs; a program
		// that does not fit continues in the next chunk.
		var chunk []slice
		total := 0
		for i < len(due) && total < cfg.ChunkHosts {
			p := due[i]
			all, err := readHosts(filepath.Join(cfg.EnumDir, p.platform, p.dir, "hostnames.txt"))
			if err != nil {
				return written, err
			}
			s := slice{prog: p, all: all, started: cfg.Now().UTC()}
			rest := all
			if p.progress != nil {
				s.started, s.partial = p.progress.StartedAt, true
				// Hosts added to the list after the cursor's position was
				// passed are left for the next check.
				k := sort.SearchStrings(all, p.progress.Cursor)
				for k < len(all) && all[k] <= p.progress.Cursor {
					k++
				}
				rest = all[k:]
			}
			take := min(len(rest), cfg.ChunkHosts-total)
			s.hosts, s.last = rest[:take], take == len(rest)
			chunk = append(chunk, s)
			total += take
			if s.last {
				i++
			} else {
				due[i].progress = &Progress{StartedAt: s.started, Cursor: s.hosts[take-1]}
			}
		}
		n, err := checkChunk(ctx, cfg, chunk)
		written += n
		if err != nil {
			return written, err
		}
	}
	log.Info().Int("written", written).Dur("elapsed", cfg.Now().Sub(start).Round(time.Second)).Msg("dns done")
	return written, nil
}

func checkChunk(ctx context.Context, cfg Config, chunk []slice) (int, error) {
	started := cfg.Now()
	var all, recheck []string
	seen := map[string]bool{}
	for _, s := range chunk {
		for _, h := range s.hosts {
			if !seen[h] {
				seen[h] = true
				all = append(all, h)
			}
		}
	}
	got, err := cfg.Resolve(ctx, all)
	if err != nil {
		return 0, fmt.Errorf("resolve: %w", err)
	}
	// A host that resolved at the last check but not now gets one more try,
	// so a lookup that timed out does not drop it.
	queued := map[string]bool{}
	for _, s := range chunk {
		prev := readRecords(filepath.Join(cfg.OutDir, s.prog.platform, s.prog.dir, "dns.jsonl"))
		for _, h := range s.hosts {
			if _, was := prev[h]; was && !queued[h] {
				if _, ok := got[h]; !ok {
					queued[h] = true
					recheck = append(recheck, h)
				}
			}
		}
	}
	if len(recheck) > 0 {
		sort.Strings(recheck)
		again, err := cfg.Resolve(ctx, recheck)
		if err != nil {
			return 0, fmt.Errorf("recheck: %w", err)
		}
		for h, r := range again {
			got[h] = r
		}
	}
	wild, err := wildcardAnswers(ctx, cfg.Resolve, got)
	if err != nil {
		return 0, fmt.Errorf("wildcard probes: %w", err)
	}
	for h, r := range got {
		r.Wildcard = isHostWildcard(h, r, wild)
		got[h] = r
	}

	written, finished := 0, 0
	now := cfg.Now().UTC()
	for _, s := range chunk {
		dir := filepath.Join(cfg.OutDir, s.prog.platform, s.prog.dir)
		recs := map[string]Record{}
		if s.partial {
			recs = readRecords(filepath.Join(dir, "partial.jsonl"))
		}
		for _, h := range s.hosts {
			if r, ok := got[h]; ok {
				recs[h] = r
			}
		}
		if !s.last {
			if err := writeRecords(filepath.Join(dir, "partial.jsonl"), recs); err != nil {
				return written, err
			}
			if err := writeJSON(filepath.Join(dir, "progress.json"), Progress{StartedAt: s.started, Cursor: s.hosts[len(s.hosts)-1]}); err != nil {
				return written, err
			}
			continue
		}
		finished++
		n, err := finishProgram(dir, s, recs, now)
		written += n
		if err != nil {
			return written, err
		}
	}
	log.Info().Int("slices", len(chunk)).Int("finished", finished).Int("hosts", len(all)).Int("resolved", len(got)).Int("rechecked", len(recheck)).Dur("took", cfg.Now().Sub(started).Round(time.Second)).Msg("dns chunk done")
	return written, nil
}

// finishProgram writes a program's snapshot from the records of its whole
// check and clears the check's progress. It returns 1 when it wrote one.
func finishProgram(dir string, s slice, recs map[string]Record, now time.Time) (int, error) {
	var list []Record
	var resolved []string
	wildcards := 0
	for _, h := range s.all { // hosts dropped from the list since the check began are left out
		r, ok := recs[h]
		if !ok {
			continue
		}
		list = append(list, r)
		if r.Wildcard {
			wildcards++
		} else {
			resolved = append(resolved, h)
		}
	}
	meta := Meta{CheckedAt: now, StartedAt: s.started, Hosts: len(s.all), Resolved: len(list), Wildcard: wildcards}
	if err := clearProgress(dir); err != nil {
		return 0, err
	}
	if heldBack(s.prog.meta, meta) {
		held := s.prog.meta
		held.Held++
		log.Warn().Str("program", s.prog.key()).Int("resolved", meta.Resolved).Int("previous", s.prog.meta.Resolved).Msg("far fewer hosts resolved than last time; keeping the previous snapshot")
		return 0, writeJSON(filepath.Join(dir, "meta.json"), held)
	}
	return 1, writeProgram(dir, list, resolved, meta)
}

func clearProgress(dir string) error {
	for _, name := range []string{"partial.jsonl", "progress.json"} {
		if err := store.RemoveData(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// heldBack reports whether a new result looks like a failed run rather than
// real change: fewer than half the hosts resolve that did last time, while
// the host list did not shrink much. After two held runs the result is
// accepted, so a real outage is recorded eventually.
func heldBack(prev, cur Meta) bool {
	if prev.CheckedAt.IsZero() || prev.Held >= 2 || prev.Resolved < 20 {
		return false
	}
	return cur.Resolved*2 < prev.Resolved && cur.Hosts*5 >= prev.Hosts*4
}

// wildcard is the answer a zone gives for names that do not exist.
type wildcard struct {
	ips    map[string]bool
	cnames map[string]bool
}

const probesPerZone = 3

// wildcardAnswers looks up random names under the parent (and base ancestor)
// of every resolving host and returns the answers of zones with a wildcard record.
func wildcardAnswers(ctx context.Context, resolve ResolveFunc, got map[string]Record) (map[string]*wildcard, error) {
	probeZone := map[string]string{}
	var probes []string
	zones := map[string]bool{}
	addZone := func(z string) {
		if z == "" || zones[z] {
			return
		}
		zones[z] = true
		for i := 0; i < probesPerZone; i++ {
			name := randomLabel() + "." + z
			probeZone[name] = z
			probes = append(probes, name)
		}
	}
	for h := range got {
		p := parent(h)
		if p == "" {
			continue
		}
		addZone(p)
		if base := baseZone(p); base != "" && base != p {
			addZone(base)
		}
	}
	out := map[string]*wildcard{}
	if len(probes) == 0 {
		return out, nil
	}
	sort.Strings(probes)
	res, err := resolve(ctx, probes)
	if err != nil {
		return nil, err
	}
	for name, r := range res {
		z := probeZone[name]
		if z == "" {
			continue
		}
		w := out[z]
		if w == nil {
			w = &wildcard{ips: map[string]bool{}, cnames: map[string]bool{}}
			out[z] = w
		}
		for _, ip := range append(append([]string(nil), r.A...), r.AAAA...) {
			w.ips[ip] = true
		}
		if n := len(r.CNAME); n > 0 {
			w.cnames[r.CNAME[0]] = true
			w.cnames[r.CNAME[n-1]] = true
		}
	}
	return out, nil
}

// isHostWildcard checks a host against its immediate parent zone and any
// ancestor zone that returned a wildcard answer.
func isHostWildcard(host string, r Record, wild map[string]*wildcard) bool {
	for z := parent(host); z != ""; z = parent(z) {
		if isWildcard(r, wild[z]) {
			return true
		}
	}
	return false
}

// isWildcard reports whether a host's answer is its zone's wildcard answer:
// the same direct or final CNAME target, or addresses matching the wildcard
// pool (including rotating multi-IP wildcard pools).
func isWildcard(r Record, w *wildcard) bool {
	if w == nil {
		return false
	}
	if n := len(r.CNAME); n > 0 && (w.cnames[r.CNAME[0]] || w.cnames[r.CNAME[n-1]]) {
		return true
	}
	if len(r.A) > 0 {
		return matchesWildcardIPs(r.A, w.ips)
	}
	if len(r.AAAA) > 0 {
		return matchesWildcardIPs(r.AAAA, w.ips)
	}
	return false
}

func matchesWildcardIPs(ips []string, pool map[string]bool) bool {
	if len(ips) == 0 || len(pool) == 0 {
		return false
	}
	matched := 0
	for _, ip := range ips {
		if pool[ip] {
			matched++
		}
	}
	if matched == len(ips) {
		return true
	}
	// Rotating multi-IP wildcard pools (e.g. round-robin AWS ALB / Route53
	// returning a random subset per lookup) may include IPs not seen in the
	// wildcard probes; require at least two matching IPs and >= 50% overlap.
	return len(ips) >= 3 && matched >= 2 && matched*2 >= len(ips)
}

// baseZone returns the shortest 2-label zone (or 3-label for two-part ccTLDs
// like co.uk) at or above z, so ancestor wildcards are probed even when deep
// sub-zone probes are rate-limited.
func baseZone(z string) string {
	parts := strings.Split(z, ".")
	if len(parts) <= 2 {
		return z
	}
	last, prev := parts[len(parts)-1], parts[len(parts)-2]
	if len(last) == 2 && len(prev) <= 3 && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// parent returns the name one label up, or "" when that would be a bare TLD.
func parent(host string) string {
	i := strings.IndexByte(host, '.')
	if i < 0 {
		return ""
	}
	p := host[i+1:]
	if !strings.Contains(p, ".") {
		return ""
	}
	return p
}

func randomLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "wc-" + hex.EncodeToString(b)
}

// ---------------------------------------------------------------- files

func listPrograms(cfg Config) ([]program, error) {
	plats, err := os.ReadDir(cfg.EnumDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cfg.EnumDir, err)
	}
	var out []program
	for _, pl := range plats {
		if !pl.IsDir() || (cfg.Platform != "" && pl.Name() != cfg.Platform) {
			continue
		}
		// A program's folder is usually enum/<platform>/<handle>, but some
		// handles contain a slash (intigriti: "<company>/<program>").
		dirs, err := programDirs(filepath.Join(cfg.EnumDir, pl.Name()), "hostnames.txt")
		if err != nil {
			return nil, err
		}
		for _, d := range dirs {
			if cfg.Handle != "" && d != cfg.Handle {
				continue
			}
			p := program{platform: pl.Name(), dir: d}
			raw, err := store.ReadData(filepath.Join(cfg.OutDir, pl.Name(), d, "meta.json"))
			if err != nil || json.Unmarshal(raw, &p.meta) != nil || p.meta.CheckedAt.IsZero() {
				p.never = true
			}
			var prog Progress
			if raw, err := store.ReadData(filepath.Join(cfg.OutDir, pl.Name(), d, "progress.json")); err == nil &&
				json.Unmarshal(raw, &prog) == nil && prog.Cursor != "" {
				p.progress = &prog
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// pruneGone removes snapshots of programs that no longer have enum data.
func pruneGone(cfg Config, progs []program) error {
	if cfg.Handle != "" {
		return nil
	}
	keep := map[string]bool{}
	for _, p := range progs {
		keep[p.key()] = true
	}
	plats, err := os.ReadDir(cfg.OutDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, pl := range plats {
		if !pl.IsDir() || (cfg.Platform != "" && pl.Name() != cfg.Platform) {
			continue
		}
		base := filepath.Join(cfg.OutDir, pl.Name())
		dirs, err := programDirs(base, "meta.json")
		if err != nil {
			return err
		}
		more, err := programDirs(base, "progress.json")
		if err != nil {
			return err
		}
		for _, d := range append(dirs, more...) {
			if keep[pl.Name()+"/"+d] {
				continue
			}
			log.Info().Str("program", pl.Name()+"/"+d).Msg("removing snapshot of a program with no enum data")
			if err := os.RemoveAll(filepath.Join(base, filepath.FromSlash(d))); err != nil {
				return err
			}
			// Drop parent folders the removal left empty (nested handles).
			for parentDir := filepath.Dir(filepath.Join(base, filepath.FromSlash(d))); parentDir != base; parentDir = filepath.Dir(parentDir) {
				if os.Remove(parentDir) != nil {
					break
				}
			}
		}
	}
	return nil
}

// programDirs returns the folders under root, as slash-separated paths
// relative to it, that hold the data file name (compressed or not).
func programDirs(root, name string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return filepath.SkipDir
			}
			return err
		}
		if d.IsDir() || (d.Name() != name && d.Name() != name+".zst") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if len(out) == 0 || out[len(out)-1] != rel {
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}

func readHosts(path string) ([]string, error) {
	raw, err := store.ReadData(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
		if h == "" || seen[h] || !strings.Contains(h, ".") {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

func readRecords(path string) map[string]Record {
	out := map[string]Record{}
	raw, err := store.ReadData(path)
	if err != nil {
		return out
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var r Record
		if len(line) > 0 && json.Unmarshal(line, &r) == nil && r.Host != "" {
			out[r.Host] = r
		}
	}
	return out
}

func writeProgram(dir string, recs []Record, resolved []string, meta Meta) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	m := make(map[string]Record, len(recs))
	for _, r := range recs {
		m[r.Host] = r
	}
	if err := writeRecords(filepath.Join(dir, "dns.jsonl"), m); err != nil {
		return err
	}
	sort.Strings(resolved)
	lines := strings.Join(resolved, "\n")
	if lines != "" {
		lines += "\n"
	}
	if err := store.WriteData(filepath.Join(dir, "resolved.txt"), []byte(lines)); err != nil {
		return err
	}
	return writeJSON(filepath.Join(dir, "meta.json"), meta)
}

// writeRecords writes records as JSON lines, sorted by host.
func writeRecords(path string, recs map[string]Record) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	hosts := make([]string, 0, len(recs))
	for h := range recs {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var buf bytes.Buffer
	for _, h := range hosts {
		line, err := json.Marshal(recs[h])
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return store.WriteData(path, buf.Bytes())
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteData(path, append(raw, '\n'))
}

func dataExists(path string) bool {
	for _, p := range []string{path + ".zst", path} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- dnsx

// DnsxResolver returns a ResolveFunc that runs dnsx with the given options.
func DnsxResolver(opts tools.DnsxResolveOptions) ResolveFunc {
	return func(ctx context.Context, hosts []string) (map[string]Record, error) {
		out := make(map[string]Record, len(hosts)/2)
		o := opts
		o.Hosts = hosts
		err := tools.RunDnsxAddresses(ctx, o, func(r tools.DnsxResult) error {
			h := strings.TrimSuffix(strings.ToLower(r.Host), ".")
			if h == "" || (len(r.A) == 0 && len(r.AAAA) == 0) {
				return nil
			}
			rec := Record{Host: h, A: sortedCopy(r.A), AAAA: sortedCopy(r.AAAA), CNAME: r.CNAME}
			out[h] = rec
			return nil
		})
		return out, err
	}
}

func sortedCopy(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}
