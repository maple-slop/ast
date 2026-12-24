package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/store"
	"github.com/maple-slop/assets/internal/tools"
	"github.com/rs/zerolog/log"
)

type Discovery struct {
	Host   string `json:"host"`
	Source string `json:"source"`
	Input  string `json:"input"`
}

var commonDNSWords = []string{
	"www", "api", "app", "admin", "auth", "login", "sso", "dev", "test", "staging",
	"stage", "prod", "beta", "portal", "dashboard", "docs", "status", "mail", "vpn", "git",
	"cdn", "static", "assets", "m", "mobile", "support", "help", "internal", "uat", "sandbox",
}

func normalizeDiscoveredHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || platform.IsRedacted(s) || strings.ContainsAny(s, "* :/@\\\t\n") || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

// Source labels for Alterx output. Permutations are only guesses, so they
// count as discovered hosts only after they resolve in DNS.
const (
	sourceAlterxResolved = "alterx+dnsx"
	sourceAlterxLegacy   = "alterx" // unresolved permutations written by older runs
)

// deepWorkers bounds how many wildcards of one program run extra discovery
// at the same time.
const deepWorkers = 4

type discoveryResult struct {
	Hosts    []string
	Evidence []Discovery
	// Permutations are Alterx guesses that did not resolve.
	Permutations []string
	// DeepDone lists the deep roots whose extra discovery finished without error.
	DeepDone []string
	Err      error
}

// discover runs Subfinder on every wildcard and the enabled extra tools on
// deepRoots.
func (r *Runner) discover(ctx context.Context, handle string, targets Targets, deepRoots []string) discoveryResult {
	var res discoveryResult
	res.Hosts, res.Evidence, res.Err = r.runSubfinder(ctx, handle, targets.Wildcards)
	if !r.cfg.Discovery.Any() || len(deepRoots) == 0 {
		return res
	}
	known := append([]string(nil), res.Hosts...)
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan string)
	workers := min(deepWorkers, len(deepRoots))
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for root := range jobs {
				hosts, evidence, unresolved, err := r.discoverRoot(ctx, handle, root, known)
				mu.Lock()
				res.Hosts = append(res.Hosts, hosts...)
				res.Evidence = append(res.Evidence, evidence...)
				res.Permutations = append(res.Permutations, unresolved...)
				if err == nil && ctx.Err() == nil {
					res.DeepDone = append(res.DeepDone, root)
				} else if res.Err == nil {
					res.Err = err
				}
				mu.Unlock()
			}
		}()
	}
	for _, root := range deepRoots {
		jobs <- root
	}
	close(jobs)
	wg.Wait()
	res.Hosts = uniqueSortedLower(res.Hosts)
	res.Permutations = uniqueSortedLower(res.Permutations)
	sort.Strings(res.DeepDone)
	return res
}

// discoverRoot runs the enabled extra discovery tools for one wildcard root.
// known holds hosts already found, used as Alterx seeds.
func (r *Runner) discoverRoot(ctx context.Context, handle, root string, known []string) ([]string, []Discovery, []string, error) {
	var hosts, unresolved []string
	var evidence []Discovery
	var firstErr error
	fail := func(step string, err error) {
		log.Warn().Err(err).Str("handle", handle).Str("root", root).Msg(step + " failed")
		if firstErr == nil {
			firstErr = err
		}
	}
	add := func(source string) func(string) error {
		return func(raw string) error {
			host := normalizeDiscoveredHost(raw)
			if host == "" {
				return nil
			}
			hosts = append(hosts, host)
			evidence = append(evidence, Discovery{Host: host, Source: source, Input: root})
			return nil
		}
	}
	enabled := r.cfg.Discovery
	if enabled.Amass {
		if err := tools.RunAmassPassive(ctx, root, add("amass")); err != nil {
			fail("amass discovery", err)
		}
	}
	if enabled.DnsxBrute {
		var guessed []string
		err := tools.RunDnsxBrute(ctx, root, r.cfg.ResolversPath, commonDNSWords, func(raw string) error {
			guessed = append(guessed, raw)
			return nil
		})
		if err == nil {
			err = r.confirmResolved(ctx, guessed, root, add("dnsx-brute"))
		}
		if err != nil {
			fail("dnsx brute discovery", err)
		}
	}
	if enabled.Alterx {
		seen := map[string]bool{}
		var seeds []string
		for _, host := range uniqueSortedLower(append(append([]string(nil), known...), hosts...)) {
			seen[host] = true
			if strings.HasSuffix(host, "."+root) {
				seeds = append(seeds, host)
			}
		}
		if len(seeds) > 50 {
			seeds = seeds[:50]
		}
		var candidates []string
		err := tools.RunAlterx(ctx, seeds, 2000, func(raw string) error {
			if host := normalizeDiscoveredHost(raw); host != "" && !seen[host] {
				seen[host] = true
				candidates = append(candidates, host)
			}
			return nil
		})
		if err != nil {
			fail("alterx discovery", err)
		}
		var maybe []string
		err = tools.RunDnsxResolve(ctx, candidates, root, r.cfg.ResolversPath, func(raw string) error {
			maybe = append(maybe, raw)
			return nil
		})
		resolved := map[string]bool{}
		addResolved := add(sourceAlterxResolved)
		if err == nil {
			err = r.confirmResolved(ctx, maybe, root, func(raw string) error {
				resolved[normalizeDiscoveredHost(raw)] = true
				return addResolved(raw)
			})
		}
		if err != nil {
			fail("alterx resolution", err)
		}
		for _, host := range candidates {
			if !resolved[host] {
				unresolved = append(unresolved, host)
			}
		}
		log.Info().Str("handle", handle).Str("root", root).Int("permutations", len(candidates)).Int("resolved", len(resolved)).Msg("alterx permutations checked")
	}
	return hosts, evidence, unresolved, firstErr
}

// trustedResolvers re-check names that resolved through the large public
// resolver list, some of whose servers answer for names that do not exist.
const trustedResolvers = "1.1.1.1,8.8.8.8,9.9.9.9"

// confirmResolved emits the hosts that still resolve through trusted resolvers.
func (r *Runner) confirmResolved(ctx context.Context, hosts []string, root string, emit func(string) error) error {
	if r.cfg.ResolversPath == "" {
		for _, host := range hosts {
			if err := emit(host); err != nil {
				return err
			}
		}
		return nil
	}
	return tools.RunDnsxResolve(ctx, hosts, root, trustedResolvers, emit)
}

func writeDiscovery(path string, evidence []Discovery) error {
	seen := map[Discovery]struct{}{}
	var data []byte
	sort.Slice(evidence, func(i, j int) bool {
		a, b := evidence[i], evidence[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Input < b.Input
	})
	for _, item := range evidence {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		row, err := json.Marshal(item)
		if err != nil {
			return fmt.Errorf("marshal discovery: %w", err)
		}
		data = append(data, row...)
		data = append(data, '\n')
	}
	return store.WriteData(path, data)
}

func readDiscovery(path string) []Discovery {
	data, err := store.ReadData(path)
	if err != nil {
		return nil
	}
	var out []Discovery
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		var d Discovery
		if json.Unmarshal(sc.Bytes(), &d) == nil && d.Host != "" {
			out = append(out, d)
		}
	}
	return out
}

// cleanPriorEvidence keeps earlier discoveries so a provider outage does not
// lose hosts, but drops what older runs recorded wrongly: unresolved Alterx
// permutations, and "subfinder:unknown" rows for hosts that now have real
// Subfinder sources. It returns the cleaned evidence and the previous hosts
// that should stay in hostnames.txt.
func cleanPriorEvidence(prior, current []Discovery, previousHosts []string) ([]Discovery, []string) {
	hasSubfinderSource := map[string]bool{}
	for _, item := range append(append([]Discovery(nil), prior...), current...) {
		if platform.IsRedacted(item.Host) || platform.IsRedacted(item.Input) {
			continue
		}
		if strings.HasPrefix(item.Source, "subfinder:") && item.Source != "subfinder:unknown" {
			hasSubfinderSource[item.Host] = true
		}
	}
	dropIfOnly := map[string]bool{}
	realSource := map[string]bool{}
	var kept []Discovery
	for _, item := range prior {
		if platform.IsRedacted(item.Host) || platform.IsRedacted(item.Input) {
			if !platform.IsRedacted(item.Host) {
				dropIfOnly[item.Host] = true
			}
			continue
		}
		if item.Source == sourceAlterxLegacy {
			dropIfOnly[item.Host] = true
			continue
		}
		if item.Source == "subfinder:unknown" && hasSubfinderSource[item.Host] {
			realSource[item.Host] = true
			continue
		}
		realSource[item.Host] = true
		kept = append(kept, item)
	}
	var hosts []string
	for _, host := range previousHosts {
		if platform.IsRedacted(host) {
			continue
		}
		if dropIfOnly[host] && !realSource[host] {
			continue
		}
		hosts = append(hosts, host)
		if !realSource[host] {
			kept = append(kept, Discovery{Host: host, Source: "previous"})
			realSource[host] = true
		}
	}
	return kept, hosts
}

// updatePermutations rewrites permutations.txt: entries under roots scanned
// this run are replaced by fresh ones, entries for other roots are kept, and
// names that are now known hosts are dropped.
func updatePermutations(path string, scannedRoots, fresh, hosts []string) error {
	known := map[string]bool{}
	for _, h := range hosts {
		known[h] = true
	}
	under := func(host string) bool {
		for _, root := range scannedRoots {
			if host == root || strings.HasSuffix(host, "."+root) {
				return true
			}
		}
		return false
	}
	var out []string
	if data, err := store.ReadData(path); err == nil {
		for _, h := range strings.Fields(string(data)) {
			if !under(h) && !known[h] {
				out = append(out, h)
			}
		}
	}
	for _, h := range fresh {
		if !known[h] {
			out = append(out, h)
		}
	}
	return writeLines(path, uniqueSortedLower(out))
}

// markScanned records completion times in meta.json: last_scan when the whole
// enumeration succeeded, and deep_scanned for each root in deepDone.
func markScanned(dir string, now time.Time, scanOK bool, deepDone []string) error {
	path := filepath.Join(dir, "meta.json")
	data, err := store.ReadData(path)
	if err != nil {
		return fmt.Errorf("read meta: %w", err)
	}
	var meta ProgramMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return fmt.Errorf("parse meta: %w", err)
	}
	if scanOK {
		meta.LastScan = &now
	}
	for _, root := range deepDone {
		if meta.DeepScanned == nil {
			meta.DeepScanned = map[string]time.Time{}
		}
		meta.DeepScanned[root] = now
	}
	out, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	return store.WriteData(path, append(out, '\n'))
}
