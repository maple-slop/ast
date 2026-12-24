package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/maple-slop/assets/internal/dnscheck"
	"github.com/maple-slop/assets/internal/fetcher"
	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/platform/bugcrowd"
	"github.com/maple-slop/assets/internal/platform/hackenproof"
	"github.com/maple-slop/assets/internal/platform/hackerone"
	"github.com/maple-slop/assets/internal/platform/independent"
	"github.com/maple-slop/assets/internal/platform/intigriti"
	"github.com/maple-slop/assets/internal/platform/yeswehack"
	"github.com/maple-slop/assets/internal/readme"
	"github.com/maple-slop/assets/internal/runner"
	"github.com/maple-slop/assets/internal/store"
	"github.com/maple-slop/assets/internal/takeover"
	"github.com/maple-slop/assets/internal/tools"
	"github.com/maple-slop/assets/pkg/config"
)

var version = "0.1.0"

var (
	silent     bool
	verbose    bool
	configPath string
	resultsDir string
)

func loadConfig() (*config.Config, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if resultsDir != "" {
		cfg.ResultsDir = resultsDir
		if err := config.Validate(cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func Execute() error {
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})

	rootCmd := &cobra.Command{
		Use:           "assets",
		Short:         "Bug bounty asset inventory",
		Long:          "Collect public bug bounty program scopes and run asset enumeration",
		Version:       version,
		Example:       "  assets scrape\n  assets scrape --platform yeswehack\n  assets readme",
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	rootCmd.PersistentFlags().BoolVar(&silent, "silent", false, "Run without logs")
	rootCmd.PersistentFlags().BoolVar(&verbose, "verbose", false, "Verbose debug logs (per-request timing)")
	rootCmd.PersistentFlags().StringVar(&configPath, "config", "", "Path to YAML config")
	rootCmd.PersistentFlags().StringVar(&resultsDir, "results-dir", "", "Override results directory (default from config or \"results\")")

	rootCmd.AddCommand(scrapeCmd())
	rootCmd.AddCommand(importCSVCmd())
	rootCmd.AddCommand(readmeCmd())
	rootCmd.AddCommand(enumCmd())
	rootCmd.AddCommand(dnsCmd())
	rootCmd.AddCommand(statusCmd())

	return rootCmd.Execute()
}

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show data freshness and per-platform stats",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			return runStatus(cfg)
		},
	}
}

func runStatus(cfg *config.Config) error {
	st := store.New(cfg.ResultsDir)
	fmt.Println("assets status")
	fmt.Println("=============")

	idx, err := st.ReadIndex()
	if err != nil {
		log.Warn().Err(err).Msg("index.json not readable; run `assets scrape` first")
		idx = &store.Index{Counts: map[string]int{}, Scopes: map[string]int{}}
	}

	for _, p := range platform.AllPlatforms {
		info, statErr := os.Stat(st.ProgramsPath(p.Key) + ".zst")
		if os.IsNotExist(statErr) {
			info, statErr = os.Stat(st.ProgramsPath(p.Key))
		}
		age := "never"
		size := int64(0)
		if statErr == nil {
			age = time.Since(info.ModTime()).Round(time.Second).String() + " ago"
			size = info.Size()
		}
		fmt.Printf("  %-12s %4d progs · %5d scopes · %s · %d bytes\n", p.Name, idx.Counts[p.Key], idx.Scopes[p.Key], age, size)
	}
	fmt.Println()
	fmt.Printf("  %-12s %4d progs · %5d scopes\n", "TOTAL", idx.Total, idx.TotalScopes)
	fmt.Println()

	enumDir := st.EnumDir()
	entries, err := os.ReadDir(enumDir)
	if err != nil {
		fmt.Printf("  Enum coverage: no %s/ directory yet\n", enumDir)
		return nil
	}
	enumPlats, enumHandles := 0, 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		enumPlats++
		handles, _ := os.ReadDir(filepath.Join(enumDir, e.Name()))
		for _, h := range handles {
			if h.IsDir() {
				enumHandles++
			}
		}
	}
	fmt.Printf("  Enum coverage: %d platforms, %d programs in %s/\n", enumPlats, enumHandles, enumDir)
	return nil
}

func scrapeCmd() *cobra.Command {
	var only []string
	cmd := &cobra.Command{
		Use:   "scrape",
		Short: "Scrape public program scopes from bug bounty platforms",
		Example: "  assets scrape\n" +
			"  assets scrape --platform yeswehack --platform bugcrowd",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			if len(only) > 0 {
				cfg.Platforms = only
				if err := config.Validate(cfg); err != nil {
					return err
				}
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			return runScrape(ctx, cfg)
		},
	}
	cmd.Flags().StringSliceVarP(&only, "platform", "p", nil, "Limit to specific platforms (repeatable)")
	return cmd
}

func importCSVCmd() *cobra.Command {
	var dir, platName string
	var private bool
	cmd := &cobra.Command{
		Use:     "import-csv",
		Short:   "Import manually exported HackerOne scope CSVs into results/ (no scraping)",
		Example: "  assets import-csv --dir ./csv-exports --results-dir ./out",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			if strings.TrimSpace(dir) == "" {
				return fmt.Errorf("--dir is required")
			}
			if !platform.IsKnownPlatform(platName) {
				return fmt.Errorf("unknown platform: %s", platName)
			}
			programs, err := hackerone.ImportCSVDir(dir, hackerone.ImportCSVOptions{
				Platform: platName,
				Private:  private,
			})
			if err != nil {
				return err
			}
			st := store.New(cfg.ResultsDir)
			if err := st.WritePrograms(platName, programs); err != nil {
				return fmt.Errorf("write %s: %w", platName, err)
			}
			all, err := readAllPrograms(st, allPlatformKeys())
			if err != nil {
				return err
			}
			if err := st.WriteAggregates(all); err != nil {
				return fmt.Errorf("write aggregates: %w", err)
			}
			if err := st.WriteIndex(all); err != nil {
				return fmt.Errorf("write index: %w", err)
			}
			scopes := 0
			for _, p := range programs {
				scopes += len(p.Scopes)
			}
			log.Info().Str("platform", platName).Int("programs", len(programs)).Int("scopes", scopes).Str("results_dir", cfg.ResultsDir).Msg("csv import done")
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "Directory containing HackerOne scope CSV exports")
	cmd.Flags().StringVar(&platName, "platform", config.PlatformHackerOne, "Target platform key in results/platforms/")
	cmd.Flags().BoolVar(&private, "private", true, "Mark imported programs as private")
	return cmd
}

func dnsCmd() *cobra.Command {
	var handle, platName, resolvers string
	var every, budget time.Duration
	var threads, rateLimit, retry, chunk int
	cmd := &cobra.Command{
		Use:   "dns",
		Short: "Snapshot which enumerated hostnames resolve (writes results/dns/, reads results/enum/)",
		Example: "  assets dns --platform hackerone\n" +
			"  assets dns --platform bugcrowd --every 24h --budget 40m",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			if err := tools.RequireBinaries("dnsx"); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			_, err = dnscheck.Run(ctx, dnscheck.Config{
				EnumDir:    filepath.Join(cfg.ResultsDir, "enum"),
				OutDir:     filepath.Join(cfg.ResultsDir, "dns"),
				Platform:   platName,
				Handle:     handle,
				Every:      every,
				Budget:     budget,
				ChunkHosts: chunk,
				Resolve: dnscheck.DnsxResolver(tools.DnsxResolveOptions{
					Threads:   threads,
					RateLimit: rateLimit,
					Retry:     retry,
					Resolvers: resolvers,
				}),
			})
			return err
		},
	}
	cmd.Flags().StringVar(&platName, "platform", "", "Limit to one platform")
	cmd.Flags().StringVar(&handle, "handle", "", "Limit to one program: its folder under results/enum/<platform>/ (intigriti: <company>/<program>)")
	cmd.Flags().DurationVar(&every, "every", 0, "Skip programs checked more recently than this (0 = always check)")
	cmd.Flags().DurationVar(&budget, "budget", 0, "Stop starting new chunks after this much time (0 = no limit)")
	// Large public resolver lists include servers that answer for names that
	// do not exist, so only well-known resolvers are used by default.
	cmd.Flags().StringVar(&resolvers, "resolvers", "1.1.1.1,8.8.8.8,9.9.9.9,1.0.0.1,8.8.4.4,149.112.112.112", "DNS resolvers (comma list or file)")
	cmd.Flags().IntVar(&threads, "threads", 200, "dnsx threads")
	cmd.Flags().IntVar(&rateLimit, "rate-limit", 1500, "dnsx queries per second")
	cmd.Flags().IntVar(&retry, "retry", 3, "dnsx attempts per query")
	cmd.Flags().IntVar(&chunk, "chunk", 20000, "Hosts per dnsx run; results are written after each run")
	return cmd
}

func enumCmd() *cobra.Command {
	var handle, platName string
	var withPorts, withDNS, withTLS bool
	var deep bool
	var discoveryNames []string
	var scanEvery, deepEvery, budget, deadline, programTimeout time.Duration
	var deepMaxWildcards int
	var threads, limit, concurrency int
	cmd := &cobra.Command{
		Use:   "enum",
		Short: "Run asset enumeration (subfinder/httpx/naabu/dnsx/tlsx) per program",
		Example: "  assets enum\n" +
			"  assets enum --handle security --platform hackerone\n" +
			"  assets enum --ports --dns --tls",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			if deep {
				discoveryNames = append(discoveryNames, "all-sources", "amass", "dnsx-brute", "alterx")
			}
			discovery, allSources, err := parseDiscovery(discoveryNames)
			if err != nil {
				return err
			}
			required := []string{"subfinder", "httpx", "dnsx"}
			if discovery.Amass {
				required = append(required, "amass")
			}
			if discovery.Alterx {
				required = append(required, "alterx")
			}
			if err := tools.RequireBinaries(required...); err != nil {
				return err
			}
			start := time.Now()
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			if deadline > 0 {
				// Hard stop: cancel in-flight programs so the process exits (and CI can publish what
				// finished) before an outer job timeout kills everything.
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, deadline)
				defer cancel()
			}

			resolvers, err := runner.EnsureResolvers(ctx, runner.DefaultResolversCacheDir())
			if err != nil {
				log.Warn().Err(err).Msg("resolvers fetch failed, falling back to tool defaults")
				resolvers = ""
			}
			enumDir := filepath.Join(cfg.ResultsDir, "enum")
			rcfg := runner.Config{
				OutputDir:     enumDir,
				ResolversPath: resolvers,
				TargetWorkers: 8,
				SubfinderArgs: tools.SubfinderOptions{
					Threads:        0,
					Timeout:        15,
					RateLimit:      300,
					AllSources:     allSources,
					CollectSources: true,
				},
				HttpxArgs: tools.HttpxOptions{
					Threads:   threads,
					Timeout:   7,
					RateLimit: 500,
				},
				NaabuArgs: tools.NaabuOptions{
					Threads:   50,
					RateLimit: 2000,
					TopPorts:  "100",
					ScanType:  "c",
				},
				DnsxArgs: tools.DnsxOptions{
					Threads:   200,
					Timeout:   3,
					RateLimit: 500,
				},
				TlsxArgs: tools.TlsxOptions{
					Threads: 200,
					Timeout: 5,
				},
				WithPorts: withPorts,
				WithDNS:   withDNS,
				WithTLS:   withTLS,
				Discovery: discovery,
			}
			r := runner.New(rcfg)
			programs, err := selectPrograms(cfg, platName, handle)
			if err != nil {
				return err
			}
			work := runner.PlanWork(enumDir, programs, runner.PlanOptions{
				Now:          start.UTC(),
				ScanEvery:    scanEvery,
				Deep:         discovery.Any(),
				DeepEvery:    deepEvery,
				MaxDeepRoots: deepMaxWildcards,
			})
			if limit > 0 && limit < len(work) {
				work = work[:limit]
			}
			deepRoots := 0
			for _, w := range work {
				deepRoots += len(w.DeepRoots)
			}
			log.Info().Int("programs", len(programs)).Int("due", len(work)).Int("deep_wildcards", deepRoots).Int("concurrency", concurrency).Dur("budget", budget).Bool("ports", withPorts).Bool("dns", withDNS).Bool("tls", withTLS).Msg("enum start")
			overBudget := func() bool { return budget > 0 && time.Since(start) >= budget }
			jobs := make(chan progJob)
			var wg sync.WaitGroup
			var mu sync.Mutex
			findingsByPlatform := map[string][]takeover.Candidate{}
			done := map[string]map[string]bool{}
			skipped := 0
			for i := 0; i < concurrency; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for job := range jobs {
						prog := job.item.Program
						log.Info().Int("idx", job.idx).Int("total", len(work)).Str("platform", prog.Platform).Str("handle", prog.Handle).Bool("scan_due", job.item.ScanDue).Strs("deep", job.item.DeepRoots).Msg("enum program")
						pctx, cancel := ctx, context.CancelFunc(func() {})
						if programTimeout > 0 {
							pctx, cancel = context.WithTimeout(ctx, programTimeout)
						}
						progStart := time.Now()
						findings, err := r.Run(pctx, prog, job.item.DeepRoots)
						timedOut := pctx.Err() != nil && ctx.Err() == nil
						cancel()
						if timedOut {
							log.Warn().Str("platform", prog.Platform).Str("handle", prog.Handle).Dur("timeout", programTimeout).Msg("program timed out; partial results kept, will retry next run")
							continue
						}
						if ctx.Err() != nil {
							log.Warn().Str("platform", prog.Platform).Str("handle", prog.Handle).Dur("ran", time.Since(progStart).Round(time.Second)).Msg("deadline reached; program interrupted")
							continue
						}
						if err != nil {
							log.Error().Err(err).Str("handle", prog.Handle).Msg("enum failed")
							continue
						}
						mu.Lock()
						if done[prog.Platform] == nil {
							done[prog.Platform] = map[string]bool{}
						}
						done[prog.Platform][prog.Handle] = true
						findingsByPlatform[prog.Platform] = append(findingsByPlatform[prog.Platform], findings...)
						mu.Unlock()
					}
				}()
			}
		dispatch:
			for i, item := range work {
				if overBudget() {
					skipped = len(work) - i
					log.Warn().Dur("budget", budget).Int("left", skipped).Msg("time budget reached, not starting more programs")
					break
				}
				select {
				case <-ctx.Done():
					break dispatch
				case jobs <- progJob{idx: i + 1, item: item}:
				}
			}
			close(jobs)
			wg.Wait()
			if err := writeTakeoverFindings(cfg, enumDir, done, findingsByPlatform); err != nil {
				return err
			}
			log.Info().Int("due", len(work)).Int("left", skipped).Dur("elapsed", time.Since(start).Round(time.Second)).Msg("enum done")
			return ctx.Err()
		},
	}
	cmd.Flags().StringVar(&handle, "handle", "", "Limit to one program handle")
	cmd.Flags().StringVar(&platName, "platform", "", "Limit to one platform")
	cmd.Flags().BoolVar(&withPorts, "ports", false, "Run naabu port scan")
	cmd.Flags().BoolVar(&withDNS, "dns", false, "Run dnsx DNS records lookup")
	cmd.Flags().BoolVar(&withTLS, "tls", false, "Run tlsx TLS info collection")
	cmd.Flags().BoolVar(&deep, "deep", false, "Enable every extra discovery step (same as --discovery all-sources,amass,dnsx-brute,alterx)")
	cmd.Flags().StringSliceVar(&discoveryNames, "discovery", nil, "Extra discovery steps: all-sources, amass, dnsx-brute, alterx")
	cmd.Flags().DurationVar(&scanEvery, "scan-every", 0, "Skip programs whose last completed scan is newer than this (0 = always scan)")
	cmd.Flags().DurationVar(&deepEvery, "deep-every", 0, "Re-run extra discovery on a wildcard only when its last run is older than this (0 = always)")
	cmd.Flags().IntVar(&deepMaxWildcards, "deep-max-wildcards", 0, "Extra discovery on at most N wildcards per program per run, stalest first (0 = all)")
	cmd.Flags().DurationVar(&budget, "budget", 0, "Stop starting new programs after this much time (0 = no limit)")
	cmd.Flags().DurationVar(&deadline, "deadline", 0, "Cancel running programs and exit after this much time (0 = no limit)")
	cmd.Flags().DurationVar(&programTimeout, "program-timeout", 0, "Abort a single program after this much time (0 = no limit)")
	cmd.Flags().IntVar(&threads, "threads", 100, "Concurrent httpx workers")
	cmd.Flags().IntVar(&limit, "limit", 0, "Process at most N programs (0 = all)")
	cmd.Flags().IntVar(&concurrency, "concurrency", 8, "Programs processed in parallel")
	return cmd
}

// writeTakeoverFindings updates each platform's takeover.jsonl. Findings of
// programs scanned this run are replaced; findings of programs not scanned
// this run are kept, unless the program no longer exists on the platform.
func writeTakeoverFindings(cfg *config.Config, enumDir string, scanned map[string]map[string]bool, byPlatform map[string][]takeover.Candidate) error {
	st := store.New(cfg.ResultsDir)
	for plat, handles := range scanned {
		path := filepath.Join(enumDir, plat, "takeover.jsonl")
		current := map[string]bool{}
		if programs, err := st.ReadPrograms(plat); err == nil {
			for _, p := range programs {
				current[p.Handle] = true
			}
		}
		var findings []takeover.Candidate
		if data, err := store.ReadData(path); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				var c takeover.Candidate
				if json.Unmarshal([]byte(line), &c) != nil || c.Handle == "" {
					continue
				}
				if !handles[c.Handle] && (len(current) == 0 || current[c.Handle]) {
					findings = append(findings, c)
				}
			}
		}
		findings = append(findings, byPlatform[plat]...)
		if len(findings) == 0 {
			if err := store.RemoveData(path); err != nil {
				return err
			}
			continue
		}
		sort.SliceStable(findings, func(i, j int) bool {
			if findings[i].Handle != findings[j].Handle {
				return findings[i].Handle < findings[j].Handle
			}
			return findings[i].Host < findings[j].Host
		})
		var data []byte
		for _, c := range findings {
			row, err := json.Marshal(c)
			if err != nil {
				return fmt.Errorf("marshal finding: %w", err)
			}
			data = append(append(data, row...), '\n')
		}
		if err := store.WriteData(path, data); err != nil {
			return err
		}
		log.Info().Str("platform", plat).Int("findings", len(findings)).Str("file", path).Msg("takeover candidates written")
	}
	return nil
}

type progJob struct {
	idx  int
	item runner.WorkItem
}

// parseDiscovery turns --discovery names into the per-wildcard tools to run
// and whether Subfinder should use all of its sources.
func parseDiscovery(names []string) (runner.DiscoveryTools, bool, error) {
	var d runner.DiscoveryTools
	allSources := false
	for _, name := range names {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "":
		case "all-sources":
			allSources = true
		case "amass":
			d.Amass = true
		case "dnsx-brute":
			d.DnsxBrute = true
		case "alterx":
			d.Alterx = true
		default:
			return d, false, fmt.Errorf("unknown --discovery step %q (want all-sources, amass, dnsx-brute, alterx)", name)
		}
	}
	return d, allSources, nil
}

func selectPrograms(cfg *config.Config, platName, handle string) ([]platform.Program, error) {
	st := store.New(cfg.ResultsDir)
	var out []platform.Program
	for _, plat := range cfg.Platforms {
		if platName != "" && plat != platName {
			continue
		}
		programs, err := st.ReadPrograms(plat)
		if err != nil {
			log.Warn().Err(err).Str("platform", plat).Msg("read failed")
			continue
		}
		for _, p := range programs {
			if handle != "" && p.Handle != handle {
				continue
			}
			if handle == "" && p.Paused {
				continue // not accepting submissions; scan it explicitly with --handle
			}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no programs matched (platform=%q handle=%q); run `assets scrape` first", platName, handle)
	}
	return out, nil
}

func readmeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readme",
		Short: "Regenerate README from data/",
		RunE: func(cmd *cobra.Command, args []string) error {
			applyLogLevel()
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			return runReadme(cfg)
		},
	}
}

func applyLogLevel() {
	switch {
	case verbose:
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	case silent:
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	}
}

func runScrape(ctx context.Context, cfg *config.Config) error {
	f := fetcher.New(
		fetcher.WithUserAgent(cfg.UserAgent),
		fetcher.WithTimeout(cfg.RequestTimeout),
		fetcher.WithMaxRetries(cfg.MaxRetries),
		fetcher.WithHostConfig(fetcher.HostConfig{
			InitialConcurrency: 8,
			MinConcurrency:     1,
			MaxConcurrency:     24,
			GrowAfterSuccess:   8,
			MinInterval:        cfg.RequestDelay,
		}),
	)

	scrapers := buildScrapers(cfg, f)
	if len(scrapers) == 0 {
		return fmt.Errorf("no scrapers selected")
	}

	results := make(map[string][]platform.Program, len(scrapers))
	errs := make(map[string]error)
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(len(scrapers))

	for _, sc := range scrapers {
		go func(sc platform.Scraper) {
			defer wg.Done()
			start := time.Now()
			log.Info().Str("platform", sc.Name()).Msg("scraping")
			programs, err := sc.Scrape(ctx)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[sc.Name()] = err
				log.Error().Err(err).Str("platform", sc.Name()).Msg("scrape failed")
				return
			}
			results[sc.Name()] = programs
			log.Info().Str("platform", sc.Name()).Int("programs", len(programs)).Dur("took", time.Since(start)).Msg("scrape done")
		}(sc)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	st := store.New(cfg.ResultsDir)
	for plat, programs := range results {
		if len(programs) == 0 {
			// e.g. hackenproof without HACKENPROOF_BYPASS returns nothing; never replace real data with an empty list
			log.Warn().Str("platform", plat).Msg("scrape returned 0 programs; keeping existing data")
			continue
		}
		prev, err := st.ReadPrograms(plat)
		if err != nil {
			log.Warn().Err(err).Str("platform", plat).Msg("read previous programs failed; skipping scope preservation")
		} else if preserved := platform.PreserveScopes(prev, programs); len(preserved) > 0 {
			log.Info().Str("platform", plat).Int("count", len(preserved)).Strs("handles", preserved).Msg("preserved previous scopes for redacted/empty programs")
		}
		if err := st.WritePrograms(plat, programs); err != nil {
			return fmt.Errorf("write %s: %w", plat, err)
		}
	}
	// Rebuild derived files from every platform's stored programs, not just the ones scraped in this run,
	// so `scrape --platform X` (or a failed platform) doesn't drop the others from index/aggregates/README.
	all, err := readAllPrograms(st, allPlatformKeys())
	if err != nil {
		return err
	}
	if err := st.WriteAggregates(all); err != nil {
		return fmt.Errorf("write aggregates: %w", err)
	}
	if err := st.WriteIndex(all); err != nil {
		return fmt.Errorf("write index: %w", err)
	}
	if err := readme.Generate("README.md", all, version); err != nil {
		log.Warn().Err(err).Msg("readme regeneration failed")
	}

	if len(errs) > 0 {
		names := make([]string, 0, len(errs))
		for k := range errs {
			names = append(names, k)
		}
		sort.Strings(names)
		return fmt.Errorf("partial failure: %s", strings.Join(names, ", "))
	}
	return nil
}

func runReadme(cfg *config.Config) error {
	st := store.New(cfg.ResultsDir)
	all := map[string][]platform.Program{}
	for _, plat := range cfg.Platforms {
		programs, err := st.ReadPrograms(plat)
		if err != nil {
			log.Warn().Err(err).Str("platform", plat).Msg("read failed")
			continue
		}
		all[plat] = programs
	}
	if err := st.WriteAggregates(all); err != nil {
		log.Warn().Err(err).Msg("aggregate regen failed")
	}
	if err := st.WriteIndex(all); err != nil {
		log.Warn().Err(err).Msg("index regen failed")
	}
	return readme.Generate("README.md", all, version)
}

func buildScrapers(cfg *config.Config, f *fetcher.Fetcher) []platform.Scraper {
	deps := platform.Deps{Fetcher: f}
	scrapers := make([]platform.Scraper, 0, len(cfg.Platforms))
	for _, plat := range cfg.Platforms {
		switch plat {
		case config.PlatformHackerOne:
			scrapers = append(scrapers, hackerone.New(deps))
		case config.PlatformBugcrowd:
			scrapers = append(scrapers, bugcrowd.New(deps))
		case config.PlatformIntigriti:
			scrapers = append(scrapers, intigriti.New(deps))
		case config.PlatformYesWeHack:
			scrapers = append(scrapers, yeswehack.New(deps))
		case config.PlatformHackenProof:
			scrapers = append(scrapers, hackenproof.New(platform.Deps{
				Fetcher: f,
				APIKey:  cfg.APIKeys[config.PlatformHackenProof],
			}))
		case config.PlatformIndependent:
			scrapers = append(scrapers, independent.New(deps))
		}
	}
	return scrapers
}

func allPlatformKeys() []string {
	keys := make([]string, 0, len(platform.AllPlatforms))
	for _, p := range platform.AllPlatforms {
		keys = append(keys, p.Key)
	}
	return keys
}

func readAllPrograms(st *store.Store, plats []string) (map[string][]platform.Program, error) {
	all := make(map[string][]platform.Program, len(plats))
	for _, plat := range plats {
		programs, err := st.ReadPrograms(plat)
		if err != nil {
			return nil, err
		}
		if programs != nil {
			all[plat] = programs
		}
	}
	return all, nil
}
