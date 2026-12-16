package runner

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"time"

	"github.com/maple-slop/assets/internal/platform"
	"github.com/maple-slop/assets/internal/store"
)

// PlanOptions controls which programs and wildcards a run picks up.
// A zero interval means "always due".
type PlanOptions struct {
	Now time.Time
	// ScanEvery is how old a program's last completed scan must be before
	// it is scanned again.
	ScanEvery time.Duration
	// Deep enables extra discovery planning.
	Deep bool
	// DeepEvery is how old a wildcard's last extra discovery must be before
	// it runs again.
	DeepEvery time.Duration
	// MaxDeepRoots caps the wildcards given extra discovery per program per
	// run (0 = no cap), so very large programs progress over several runs.
	MaxDeepRoots int
}

// WorkItem is one program to run and the wildcards that get extra discovery.
type WorkItem struct {
	Program   platform.Program
	DeepRoots []string
	ScanDue   bool
	// since is the age-ordering key: the oldest relevant scan time.
	since time.Time
}

// PlanWork returns the due programs, stalest first: programs whose regular
// scan is due come before those that only need extra discovery.
func PlanWork(enumDir string, programs []platform.Program, opt PlanOptions) []WorkItem {
	var items []WorkItem
	for _, prog := range programs {
		targets := ExtractTargets(prog)
		if targets.IsEmpty() {
			continue
		}
		meta := readMeta(filepath.Join(enumDir, prog.Platform, prog.Handle, "meta.json"))
		item := WorkItem{Program: prog}
		if meta.LastScan == nil {
			item.ScanDue = true
		} else {
			item.since = *meta.LastScan
			item.ScanDue = opt.ScanEvery <= 0 || opt.Now.Sub(*meta.LastScan) >= opt.ScanEvery
		}
		if opt.Deep {
			roots := append([]string(nil), targets.Wildcards...)
			sort.SliceStable(roots, func(i, j int) bool {
				return meta.DeepScanned[roots[i]].Before(meta.DeepScanned[roots[j]])
			})
			for _, root := range roots {
				last, ok := meta.DeepScanned[root]
				if ok && opt.DeepEvery > 0 && opt.Now.Sub(last) < opt.DeepEvery {
					continue
				}
				item.DeepRoots = append(item.DeepRoots, root)
				if opt.MaxDeepRoots > 0 && len(item.DeepRoots) == opt.MaxDeepRoots {
					break
				}
			}
			if !item.ScanDue && len(item.DeepRoots) > 0 {
				item.since = meta.DeepScanned[item.DeepRoots[0]]
			}
			sort.Strings(item.DeepRoots)
		}
		if item.ScanDue || len(item.DeepRoots) > 0 {
			items = append(items, item)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].ScanDue != items[j].ScanDue {
			return items[i].ScanDue
		}
		return items[i].since.Before(items[j].since)
	})
	return items
}

func readMeta(path string) ProgramMeta {
	var meta ProgramMeta
	if data, err := store.ReadData(path); err == nil {
		_ = json.Unmarshal(data, &meta)
	}
	return meta
}
