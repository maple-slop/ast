package independent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/maple-slop/assets/internal/platform"
)

const DefaultProjectDiscoveryURL = "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/dist/data.json"

// Hosts of platforms that already have dedicated scrapers in this repository.
// Entries pointing to them are skipped so independent only adds programs not covered elsewhere.
var scrapedPlatformHosts = []string{
	"hackerone.com",
	"bugcrowd.com",
	"intigriti.com",
	"yeswehack.com",
	"hackenproof.com",
}

// RFC 1035/1123 hostname with at least two labels, matching runner.isValidTargetHost and compile_scope.py.
var pdDomainRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

type pdDoc struct {
	Programs []pdProgram `json:"programs"`
}

type pdProgram struct {
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Bounty  bool     `json:"bounty"`
	Swag    bool     `json:"swag"`
	Domains []string `json:"domains"`
}

// ParseProjectDiscovery parses ProjectDiscovery's public-bugbounty-programs dist/data.json,
// keeping programs not hosted on the dedicated scraped platforms.
func ParseProjectDiscovery(body []byte, fetchedAt time.Time) ([]platform.Program, error) {
	entries, err := parsePDEntries(body, fetchedAt)
	if err != nil {
		return nil, err
	}
	return finalizeEntries(entries), nil
}

func parsePDEntries(body []byte, fetchedAt time.Time) ([]entry, error) {
	var doc pdDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode projectdiscovery json: %w", err)
	}
	if len(doc.Programs) == 0 {
		return nil, fmt.Errorf("no programs in projectdiscovery json")
	}

	var entries []entry
	invalid := 0
	totalScopes := 0
	for _, p := range doc.Programs {
		p.Name = strings.TrimSpace(p.Name)
		p.URL = strings.TrimSpace(p.URL)
		if p.Name == "" || !validPolicyURL(p.URL) {
			invalid++
			log.Warn().Str("name", p.Name).Str("url", p.URL).Msg("independent/pd: skip entry without name or http(s) url")
			continue
		}
		if isScrapedPlatformURL(p.URL) {
			continue
		}
		slug := Slugify(p.Name)
		if slug == "" {
			invalid++
			log.Warn().Str("name", p.Name).Msg("independent/pd: skip entry with empty handle")
			continue
		}
		var scopes []platform.Scope
		for _, d := range p.Domains {
			if sc, ok := parsePDDomain(d); ok {
				scopes = append(scopes, sc)
			}
		}
		scopes = dedupScopes(scopes)
		totalScopes += len(scopes)
		entries = append(entries, entry{
			slug:     slug,
			canonURL: canonicalURL(p.URL),
			prog: platform.Program{
				Platform:     name,
				Name:         p.Name,
				URL:          p.URL,
				OffersBounty: p.Bounty,
				Scopes:       scopes,
				FetchedAt:    fetchedAt,
			},
		})
	}
	total := len(doc.Programs)
	if float64(invalid) > maxInvalidRatio*float64(total) {
		return nil, fmt.Errorf("%d of %d projectdiscovery programs invalid; upstream format changed?", invalid, total)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no valid independent projectdiscovery programs (%d invalid of %d)", invalid, total)
	}
	if totalScopes == 0 {
		return nil, fmt.Errorf("no valid domains across %d projectdiscovery programs; upstream format changed?", len(entries))
	}
	return entries, nil
}

func isScrapedPlatformURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, plat := range scrapedPlatformHosts {
		if host == plat || strings.HasSuffix(host, "."+plat) {
			return true
		}
	}
	return false
}

// parsePDDomain converts a root domain from ProjectDiscovery's Chaos list into a wildcard scope.
// ProjectDiscovery intentionally stores bare apex domains (without "*.") for wildcard subdomain
// enumeration, and may include major domains like youtube.com (Google) or facebook.com (Facebook),
// so sharedHosts and prose notTLD filtering from free-text parsing are deliberately not applied.
func parsePDDomain(raw string) (platform.Scope, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimSuffix(d, "/")
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	if len(d) > 253 || !pdDomainRe.MatchString(d) {
		return platform.Scope{}, false
	}
	labels := strings.Split(d, ".")
	tld := labels[len(labels)-1]
	if len(tld) < 2 || tld[0] < 'a' || tld[0] > 'z' {
		return platform.Scope{}, false
	}
	return platform.Scope{
		Identifier: "*." + d,
		Type:       platform.AssetWildcard,
		Eligible:   true,
	}, true
}
