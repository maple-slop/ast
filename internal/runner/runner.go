package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/store"
	"github.com/maple-slop/assets/internal/takeover"
	"github.com/maple-slop/assets/internal/tools"
)

type ProgramMeta struct {
	Platform    string    `json:"platform"`
	Handle      string    `json:"handle"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Wildcards   []string  `json:"wildcards"`
	DirectHosts []string  `json:"direct_hosts"`
	AddedAt     time.Time `json:"added_at"`
	LastSeen    time.Time `json:"last_seen"`
	Archived    bool      `json:"archived"`
	// LastScan is when the last enumeration of this program completed.
	LastScan *time.Time `json:"last_scan,omitempty"`
	// DeepScanned maps each wildcard to when extra discovery tools last
	// completed for it.
	DeepScanned map[string]time.Time `json:"deep_scanned,omitempty"`
}

// DiscoveryTools selects the discovery steps that run per wildcard in
// addition to Subfinder.
type DiscoveryTools struct {
	Amass     bool
	DnsxBrute bool
	Alterx    bool
}

func (d DiscoveryTools) Any() bool { return d.Amass || d.DnsxBrute || d.Alterx }

type Config struct {
	OutputDir     string
	ResolversPath string
	SubfinderArgs tools.SubfinderOptions
	HttpxArgs     tools.HttpxOptions
	NaabuArgs     tools.NaabuOptions
	DnsxArgs      tools.DnsxOptions
	TlsxArgs      tools.TlsxOptions
	WithPorts     bool
	WithDNS       bool
	WithTLS       bool
	TargetWorkers int
	Discovery     DiscoveryTools
}

type Runner struct {
	cfg Config
}

func New(cfg Config) *Runner {
	if cfg.TargetWorkers <= 0 {
		cfg.TargetWorkers = 4
	}
	return &Runner{cfg: cfg}
}

// Run enumerates one program. Extra discovery tools run only for deepRoots,
// which should be wildcards of the program.
func (r *Runner) Run(ctx context.Context, prog platform.Program, deepRoots []string) ([]takeover.Candidate, error) {
	targets := ExtractTargets(prog)
	if targets.IsEmpty() {
		log.Info().Str("handle", prog.Handle).Str("platform", prog.Platform).Msg("no enumerable targets, skipping")
		return nil, nil
	}
	dir := filepath.Join(r.cfg.OutputDir, prog.Platform, prog.Handle)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}

	if err := r.writeMeta(dir, prog, targets); err != nil {
		return nil, err
	}

	found := r.discover(ctx, prog.Handle, targets, deepRoots)
	if found.Err != nil {
		log.Warn().Err(found.Err).Str("handle", prog.Handle).Msg("discovery step failed")
	}
	enumerated, evidence := found.Hosts, found.Evidence
	hosts := mergeHosts(enumerated, targets.DirectHosts)
	for _, host := range targets.DirectHosts {
		evidence = append(evidence, Discovery{Host: host, Source: "scope", Input: host})
	}
	// Retain previously discovered names even when a provider is unavailable today.
	previousHosts, _ := store.ReadData(filepath.Join(dir, "hostnames.txt"))
	priorEvidence, keepPrior := cleanPriorEvidence(readDiscovery(filepath.Join(dir, "discovery.jsonl")), evidence, strings.Fields(string(previousHosts)))
	hosts = mergeHosts(hosts, keepPrior)
	if err := writeDiscovery(filepath.Join(dir, "discovery.jsonl"), append(priorEvidence, evidence...)); err != nil {
		return nil, err
	}
	probeHosts := hosts
	if err := writeLines(filepath.Join(dir, "hostnames.txt"), hosts); err != nil {
		return nil, err
	}
	if r.cfg.Discovery.Alterx && len(found.DeepDone) > 0 {
		if err := updatePermutations(filepath.Join(dir, "permutations.txt"), found.DeepDone, found.Permutations, hosts); err != nil {
			return nil, err
		}
	}
	log.Info().Str("handle", prog.Handle).Int("wildcards", len(targets.Wildcards)).Int("direct", len(targets.DirectHosts)).Int("enumerated", len(enumerated)).Int("total_hosts", len(hosts)).Msg("hosts ready")
	if len(hosts) == 0 {
		if ctx.Err() == nil {
			if err := markScanned(dir, time.Now().UTC(), found.Err == nil, found.DeepDone); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}

	previous := readPreviousAlive(filepath.Join(dir, "alive.jsonl"))
	aliveURLs, results, err := r.runHttpx(ctx, dir, probeHosts)
	if err != nil {
		log.Warn().Err(err).Str("handle", prog.Handle).Msg("httpx step failed")
	}
	log.Info().Str("handle", prog.Handle).Int("alive", len(aliveURLs)).Msg("httpx done")

	var findings []takeover.Candidate
	// A failed or interrupted httpx leaves partial results; diffing them against the previous
	// run would report every missing host as takeover drift.
	if len(previous) > 0 && err == nil {
		dnsxOpts := r.cfg.DnsxArgs
		if dnsxOpts.Resolvers == "" {
			dnsxOpts.Resolvers = r.cfg.ResolversPath
		}
		findings, err = takeover.Diff(ctx, previous, results, dnsxOpts)
		if err != nil {
			log.Warn().Err(err).Str("handle", prog.Handle).Msg("takeover diff failed")
		} else if len(findings) > 0 {
			for i := range findings {
				findings[i].Platform = prog.Platform
				findings[i].Handle = prog.Handle
			}
			log.Warn().Str("handle", prog.Handle).Int("findings", len(findings)).Msg("possible subdomain takeover drift detected")
		}
	}

	if r.cfg.WithPorts || r.cfg.WithDNS || r.cfg.WithTLS {
		r.runParallelProbes(ctx, dir, probeHosts, prog.Handle)
	}
	if ctx.Err() == nil {
		if err := markScanned(dir, time.Now().UTC(), found.Err == nil, found.DeepDone); err != nil {
			return findings, err
		}
	}
	return findings, nil
}

func readPreviousAlive(path string) []tools.HttpxResult {
	data, err := store.ReadData(path)
	if err != nil {
		return nil
	}
	var out []tools.HttpxResult
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		var r tools.HttpxResult
		if err := json.Unmarshal(sc.Bytes(), &r); err == nil && r.Host != "" {
			out = append(out, r)
		}
	}
	return out
}

func (r *Runner) runParallelProbes(ctx context.Context, dir string, hosts []string, handle string) {
	var wg sync.WaitGroup
	if r.cfg.WithPorts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.runNaabu(ctx, dir, hosts); err != nil {
				log.Warn().Err(err).Str("handle", handle).Msg("naabu step failed")
			}
		}()
	}
	if r.cfg.WithDNS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.runDnsx(ctx, dir, hosts); err != nil {
				log.Warn().Err(err).Str("handle", handle).Msg("dnsx step failed")
			}
		}()
	}
	if r.cfg.WithTLS {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.runTlsx(ctx, dir, tlsTargetsFromHosts(hosts)); err != nil {
				log.Warn().Err(err).Str("handle", handle).Msg("tlsx step failed")
			}
		}()
	}
	wg.Wait()
}

func (r *Runner) runSubfinder(ctx context.Context, handle string, targets []string) ([]string, []Discovery, error) {
	var mu sync.Mutex
	hostsByTarget := make([]string, 0, 1024)
	var evidence []Discovery
	resolvers := r.cfg.ResolversPath

	workers := r.cfg.TargetWorkers
	if workers > len(targets) {
		workers = len(targets)
	}
	jobs := make(chan string)
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				opts := r.cfg.SubfinderArgs
				opts.Domain = target
				if opts.Resolvers == "" {
					opts.Resolvers = resolvers
				}
				err := tools.RunSubfinder(ctx, opts, func(res tools.SubfinderResult) error {
					if res.Host == "" {
						return nil
					}
					host := normalizeDiscoveredHost(res.Host)
					if host == "" {
						return nil
					}
					mu.Lock()
					hostsByTarget = append(hostsByTarget, host)
					sources := res.Sources
					if len(sources) == 0 {
						sources = []string{res.Source}
					}
					for _, source := range sources {
						if source == "" {
							source = "unknown"
						}
						evidence = append(evidence, Discovery{Host: host, Source: "subfinder:" + source, Input: target})
					}
					mu.Unlock()
					return nil
				})
				if err != nil {
					log.Warn().Err(err).Str("handle", handle).Str("target", target).Msg("subfinder target failed")
					errOnce.Do(func() { firstErr = err })
				}
			}
		}()
	}
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	return uniqueSortedLower(hostsByTarget), evidence, firstErr
}

// streamJSONL collects the records a tool emits and stores them as JSON
// lines sorted by content, so an unchanged result set gives an unchanged file
// regardless of the order the tool printed it in. Nothing is written when run
// fails, keeping the previous file.
func streamJSONL[T any](path string, run func(emit func(T) error) error) error {
	var lines []string
	if err := run(func(v T) error {
		row, err := json.Marshal(v)
		if err != nil {
			return err
		}
		lines = append(lines, string(row))
		return nil
	}); err != nil {
		return err
	}
	sort.Strings(lines)
	return writeLines(path, lines)
}

func (r *Runner) runHttpx(ctx context.Context, dir string, hosts []string) ([]string, []tools.HttpxResult, error) {
	var alive []string
	var results []tools.HttpxResult
	err := streamJSONL(filepath.Join(dir, "alive.jsonl"), func(emit func(tools.HttpxResult) error) error {
		opts := r.cfg.HttpxArgs
		opts.Hosts = hosts
		return tools.RunHttpx(ctx, opts, func(res tools.HttpxResult) error {
			if err := emit(res); err != nil {
				return err
			}
			results = append(results, res)
			if res.URL != "" {
				alive = append(alive, res.URL)
			}
			return nil
		})
	})
	return alive, results, err
}

func (r *Runner) runNaabu(ctx context.Context, dir string, hosts []string) error {
	return streamJSONL(filepath.Join(dir, "ports.jsonl"), func(emit func(tools.NaabuResult) error) error {
		opts := r.cfg.NaabuArgs
		opts.Hosts = hosts
		return tools.RunNaabu(ctx, opts, emit)
	})
}

func (r *Runner) runDnsx(ctx context.Context, dir string, hosts []string) error {
	return streamJSONL(filepath.Join(dir, "dns.jsonl"), func(emit func(tools.DnsxResult) error) error {
		opts := r.cfg.DnsxArgs
		opts.Hosts = hosts
		if opts.Resolvers == "" {
			opts.Resolvers = r.cfg.ResolversPath
		}
		return tools.RunDnsx(ctx, opts, emit)
	})
}

func (r *Runner) runTlsx(ctx context.Context, dir string, hosts []string) error {
	return streamJSONL(filepath.Join(dir, "tls.jsonl"), func(emit func(tools.TlsxResult) error) error {
		opts := r.cfg.TlsxArgs
		opts.Hosts = hosts
		return tools.RunTlsx(ctx, opts, emit)
	})
}

func mergeHosts(enumerated, direct []string) []string {
	return uniqueSortedLower(append(append([]string(nil), enumerated...), direct...))
}

func (r *Runner) writeMeta(dir string, prog platform.Program, targets Targets) error {
	path := filepath.Join(dir, "meta.json")
	now := time.Now().UTC()
	meta := ProgramMeta{
		Platform:    prog.Platform,
		Handle:      prog.Handle,
		Name:        prog.Name,
		URL:         prog.URL,
		Wildcards:   targets.Wildcards,
		DirectHosts: targets.DirectHosts,
		AddedAt:     now,
		LastSeen:    now,
	}
	if existing, err := store.ReadData(path); err == nil {
		var prev ProgramMeta
		if err := json.Unmarshal(existing, &prev); err == nil {
			if !prev.AddedAt.IsZero() {
				meta.AddedAt = prev.AddedAt
			}
			meta.LastScan = prev.LastScan
			for _, root := range targets.Wildcards {
				if t, ok := prev.DeepScanned[root]; ok {
					if meta.DeepScanned == nil {
						meta.DeepScanned = map[string]time.Time{}
					}
					meta.DeepScanned[root] = t
				}
			}
		}
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	return store.WriteData(path, append(data, '\n'))
}

type Targets struct {
	Wildcards   []string
	DirectHosts []string
}

func (t Targets) IsEmpty() bool {
	return len(t.Wildcards) == 0 && len(t.DirectHosts) == 0
}

// isValidTargetHost validates a target hostname (expected to be lowercased,
// as returned by scopeHostname).
func isValidTargetHost(host string, requireDot bool) bool {
	if host == "" || len(host) > 253 || platform.IsRedacted(host) {
		return false
	}
	if requireDot && !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func ExtractTargets(prog platform.Program) Targets {
	wcSeen := map[string]struct{}{}
	hostSeen := map[string]struct{}{}
	var t Targets
	for _, sc := range prog.Scopes {
		if !sc.Eligible {
			continue
		}
		ident := strings.TrimSpace(sc.Identifier)
		if ident == "" || platform.IsRedacted(ident) {
			continue
		}
		switch sc.Type {
		case platform.AssetWildcard:
			raw := scopeHostname(ident)
			hadWildcardPrefix := strings.HasPrefix(raw, "*.")
			base := strings.TrimPrefix(raw, "*.")
			if !isValidTargetHost(base, !hadWildcardPrefix) {
				continue
			}
			addUnique(&t.Wildcards, wcSeen, base)
		case platform.AssetURL, platform.AssetAPI:
			host := scopeHostname(ident)
			if !isValidTargetHost(host, true) {
				continue
			}
			addUnique(&t.DirectHosts, hostSeen, host)
		}
	}
	sort.Strings(t.Wildcards)
	sort.Strings(t.DirectHosts)
	return t
}

func scopeHostname(ident string) string {
	ident = strings.TrimSpace(ident)
	if !strings.Contains(ident, "://") {
		ident = "https://" + ident
	}
	u, err := url.Parse(ident)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

func (t Targets) AllUnique() []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(t.Wildcards)+len(t.DirectHosts))
	for _, list := range [][]string{t.Wildcards, t.DirectHosts} {
		for _, s := range list {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func addUnique(out *[]string, seen map[string]struct{}, s string) {
	if _, ok := seen[s]; ok {
		return
	}
	seen[s] = struct{}{}
	*out = append(*out, s)
}

func writeLines(path string, lines []string) error {
	var buf bytes.Buffer
	for _, l := range lines {
		buf.WriteString(l)
		buf.WriteByte('\n')
	}
	return store.WriteData(path, buf.Bytes())
}

func uniqueSortedLower(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func tlsTargetsFromHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, h+":443")
	}
	return out
}
