// Package independent imports self-hosted programs from the community-maintained
// Lissy93/bug-bounties directory (independent-programs.yml).
package independent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"

	"github.com/maple-slop/assets/internal/platform"
)

const (
	name       = "independent"
	DefaultURL = "https://raw.githubusercontent.com/Lissy93/bug-bounties/main/independent-programs.yml"
	maxBody    = 16 << 20
	// Fail the whole scrape (keeping the previous data) when more than this share of entries is unusable:
	// that points at an upstream schema change rather than a few bad submissions.
	maxInvalidRatio = 0.2
)

type Scraper struct {
	deps platform.Deps
	url  string
}

func New(deps platform.Deps) *Scraper { return &Scraper{deps: deps, url: DefaultURL} }

// NewWithURL is New with a custom source URL (tests).
func NewWithURL(deps platform.Deps, u string) *Scraper { return &Scraper{deps: deps, url: u} }

func (s *Scraper) Name() string { return name }

func (s *Scraper) Scrape(ctx context.Context) ([]platform.Program, error) {
	body, err := s.deps.Fetcher.GetBody(ctx, s.url, nil, maxBody)
	if err != nil {
		return nil, fmt.Errorf("fetch: %w", err)
	}
	programs, err := Parse(body, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	log.Info().Str("platform", name).Int("count", len(programs)).Msg("parsed independent programs")
	return programs, nil
}

// stringList accepts a YAML sequence of scalars (or a single scalar), ignoring anything else.
type stringList []string

func (l *stringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*l = stringList{n.Value}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				*l = append(*l, c.Value)
			}
		}
	}
	return nil
}

// scopeItem accepts `{target, type}` maps or bare strings.
type scopeItem struct {
	Target string
	Type   string
}

func (s *scopeItem) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		s.Target = n.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind != yaml.ScalarNode {
				continue
			}
			switch k.Value {
			case "target":
				s.Target = v.Value
			case "type":
				s.Type = v.Value
			}
		}
	}
	return nil
}

// number accepts ints, floats and numeric strings ("1,000"); anything else is 0.
type number float64

func (x *number) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return nil
	}
	v := strings.NewReplacer(",", "", "_", "", "$", "").Replace(strings.TrimSpace(n.Value))
	f, err := strconv.ParseFloat(v, 64)
	if err == nil {
		*x = number(f)
	}
	return nil
}

type company struct {
	Company     string            `yaml:"company"`
	URL         string            `yaml:"url"`
	Handle      string            `yaml:"handle"`
	Rewards     stringList        `yaml:"rewards"`
	ProgramType string            `yaml:"program_type"`
	Status      string            `yaml:"status"`
	Managed     bool              `yaml:"managed"`
	MinPayout   number            `yaml:"min_payout"`
	MaxPayout   number            `yaml:"max_payout"`
	PayoutTable map[string]number `yaml:"payout_table"`
	Domains     stringList        `yaml:"domains"`
	Scope       []scopeItem       `yaml:"scope"`
	OutOfScope  stringList        `yaml:"out_of_scope"`
}

// Parse converts the upstream YAML into programs. Unusable entries are skipped with a warning;
// an error is returned only when the document as a whole looks broken.
func Parse(body []byte, fetchedAt time.Time) ([]platform.Program, error) {
	var doc struct {
		Companies []yaml.Node `yaml:"companies"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	if len(doc.Companies) == 0 {
		return nil, fmt.Errorf("no companies in yaml")
	}

	type entry struct {
		c    company
		slug string
		url  string
	}
	var entries []entry
	invalid := 0
	for i := range doc.Companies {
		var c company
		if err := doc.Companies[i].Decode(&c); err != nil {
			invalid++
			log.Warn().Err(err).Int("line", doc.Companies[i].Line).Msg("independent: skip undecodable entry")
			continue
		}
		c.Company = strings.TrimSpace(c.Company)
		c.URL = strings.TrimSpace(c.URL)
		if c.Company == "" || !validPolicyURL(c.URL) {
			invalid++
			log.Warn().Str("company", c.Company).Str("url", c.URL).Int("line", doc.Companies[i].Line).Msg("independent: skip entry without name or http(s) url")
			continue
		}
		slug := Slugify(c.Handle)
		if slug == "" {
			slug = Slugify(c.Company)
		}
		if slug == "" {
			invalid++
			log.Warn().Str("company", c.Company).Msg("independent: skip entry with empty handle")
			continue
		}
		entries = append(entries, entry{c: c, slug: slug, url: c.URL})
	}
	total := len(doc.Companies)
	if len(entries) == 0 {
		return nil, fmt.Errorf("no valid companies (%d invalid)", invalid)
	}
	if float64(invalid) > maxInvalidRatio*float64(total) {
		return nil, fmt.Errorf("%d of %d companies invalid; upstream format changed?", invalid, total)
	}

	// Handles become enum/independent/<handle> directories, so they must be stable: a slug collision
	// between different policy URLs is resolved with a hash of the URL (independent of entry order);
	// entries sharing slug and URL are merged.
	urlsBySlug := map[string]map[string]bool{}
	for _, e := range entries {
		if urlsBySlug[e.slug] == nil {
			urlsBySlug[e.slug] = map[string]bool{}
		}
		urlsBySlug[e.slug][e.url] = true
	}
	byHandle := map[string]*platform.Program{}
	var order []string
	for _, e := range entries {
		handle := e.slug
		if len(urlsBySlug[e.slug]) > 1 {
			sum := sha256.Sum256([]byte(e.url))
			handle = e.slug + "-" + hex.EncodeToString(sum[:])[:6]
		}
		p := toProgram(e.c, handle, fetchedAt)
		if prev, ok := byHandle[handle]; ok {
			log.Warn().Str("handle", handle).Msg("independent: merging duplicate entry")
			prev.OffersBounty = prev.OffersBounty || p.OffersBounty
			prev.Paused = prev.Paused && p.Paused
			prev.Managed = prev.Managed || p.Managed
			prev.Scopes = dedupScopes(append(prev.Scopes, p.Scopes...))
			continue
		}
		byHandle[handle] = &p
		order = append(order, handle)
	}
	sort.Strings(order)
	programs := make([]platform.Program, 0, len(order))
	for _, h := range order {
		programs = append(programs, *byHandle[h])
	}
	return programs, nil
}

func validPolicyURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func toProgram(c company, handle string, fetchedAt time.Time) platform.Program {
	p := platform.Program{
		Platform:     name,
		Handle:       handle,
		Name:         c.Company,
		URL:          c.URL,
		OffersBounty: offersBounty(c),
		Managed:      c.Managed,
		Paused:       strings.EqualFold(strings.TrimSpace(c.Status), "paused"),
		FetchedAt:    fetchedAt,
	}
	var scopes []platform.Scope
	for _, s := range c.Scope {
		scopes = append(scopes, ParseLine(s.Target, s.Type, true)...)
	}
	for _, d := range c.Domains {
		scopes = append(scopes, ParseLine(d, "", true)...)
	}
	for _, o := range c.OutOfScope {
		scopes = append(scopes, ParseLine(o, "", false)...)
	}
	p.Scopes = dedupScopes(scopes)
	return p
}

func offersBounty(c company) bool {
	for _, r := range c.Rewards {
		if strings.EqualFold(strings.TrimSpace(r), "*bounty") {
			return true
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.ProgramType)) {
	case "bounty", "hybrid":
		return true
	}
	if c.MinPayout > 0 || c.MaxPayout > 0 {
		return true
	}
	for _, v := range c.PayoutTable {
		if v > 0 {
			return true
		}
	}
	return false
}

var foldMap = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a", 'ā': "a", 'ă': "a", 'ą': "a",
	'æ': "ae", 'ç': "c", 'ć': "c", 'č': "c", 'ď': "d", 'đ': "d", 'ð': "d",
	'è': "e", 'é': "e", 'ê': "e", 'ë': "e", 'ē': "e", 'ę': "e", 'ě': "e",
	'ì': "i", 'í': "i", 'î': "i", 'ï': "i", 'ı': "i", 'ł': "l", 'ľ': "l",
	'ñ': "n", 'ń': "n", 'ň': "n", 'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o", 'ő': "o",
	'œ': "oe", 'ř': "r", 'ś': "s", 'š': "s", 'ş': "s", 'ß': "ss", 'ť': "t", 'ţ': "t", 'þ': "th",
	'ù': "u", 'ú': "u", 'û': "u", 'ü': "u", 'ů': "u", 'ű': "u", 'ý': "y", 'ÿ': "y", 'ź': "z", 'ż': "z", 'ž': "z",
}

// Slugify turns a company name into a safe single-level directory name: lowercase ASCII,
// Latin diacritics folded, runs of anything else collapsed to '-'.
func Slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case foldMap[r] != "":
			b.WriteString(foldMap[r])
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}
