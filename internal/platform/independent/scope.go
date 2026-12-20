package independent

import (
	"regexp"
	"sort"
	"strings"

	"github.com/maple-slop/assets/internal/platform"
)

// Scope lines in the directory are free text written by many different people. Everything here is a
// best-effort heuristic: lines that are (lists of) hosts, URLs or wildcards become web scopes, common
// phrasings like "example.com and all subdomains" are rewritten, and anything else is kept verbatim as
// an OTHER scope so no information is lost and nothing prose-shaped reaches the web scope tools.

const hostRe = `(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+`

var (
	spaceRe = regexp.MustCompile(`\s+`)

	// "All subdomains (*.abhieo.in)", "subdomains of example.com"
	subdomainsOfRe = regexp.MustCompile(`(?i)^(?:all\s+)?(?:the\s+)?(?:sub-?domains|subdomains)\s*(?:of|under|on)?\s*\(?\s*(` + hostRe + `)\s*\)?\.?$`)
	// "All _.bentley.com subdomains", "*.example.com domains"
	underscoreWildRe = regexp.MustCompile(`(?i)^(?:all\s+)?(?:of\s+)?[_*]\.(` + hostRe + `)\s+(?:sub-?)?domains?\.?$`)
	// "checkmk.com website and its subdomains", "a.com, b.com and all their existing subdomains",
	// "range.org and all *.range.org subdomains": group 1 is the host list.
	hostsAndSubsRe = regexp.MustCompile(`(?i)^(.+?)[\s,]+(?:and|&|\+|including|incl\.?|with|plus)\s+(?:all\s+)?(?:of\s+)?(?:its\s+|their\s+)?(?:\S+\s+){0,2}?sub-?domains\b.*$`)
	// Leading filler before a host list.
	leadInRe = regexp.MustCompile(`(?i)^(?:accepted\s+targets\s+are|targets\s+are|including|includes|in\s+scope:?|all\s+of)\s+`)
	// Trailing words between the hosts and "and subdomains": "sqrx.com website, domain, and subdomains".
	trailingNounsRe = regexp.MustCompile(`(?i)(?:[\s,]+(?:website|web\s*site|site|domain|domains|web\s*app(?:lication)?))+[\s,]*$`)
	// "api.example.com — public API", "www.example.com, limited to ...": a leading host followed by prose.
	leadingHostRe = regexp.MustCompile(`^(\S+?)(?:,|:|\s+[—–-]+)\s+\S`)
	// "Public API (example.com/api)", "Projects (including example.org)".
	// "Subdomains served by third parties, such as support.example.com": the examples are excluded hosts.
	suchAsHostsRe = regexp.MustCompile(`(?i)\b(?:such\s+as|e\.g\.,?|for\s+example,?)\s+([^()]+?)\)?\.?$`)
	parenHostsRe  = regexp.MustCompile(`(?i)^[^()]{1,60}\(\s*(?:including\s+|e\.g\.?\s+|incl\.?\s+)?([^()]+)\)\.?$`)

	exclusionRe     = regexp.MustCompile(`(?i)[\s,;(]+(?:excluding|except(?:\s+for)?|with\s+the\s+exception\s+of|but\s+not|other\s+than)\s+`)
	separatorRe     = regexp.MustCompile(`(?i)\s*(?:[,;|]|\s/\s|\s+(?:and|&|or)\s+)\s*`)
	trailingParenRe = regexp.MustCompile(`^(.*?\S)\s*\(([^()]*)\)\.?$`)
	labelPrefixRe   = regexp.MustCompile(`^[^:/]{1,40}:\s+(\S.*)$`)

	tokenRe = regexp.MustCompile(`(?i)^(?:(https?)://)?((?:\*[a-z0-9-]*|[a-z0-9_-]+)(?:\.[a-z0-9_-]+)*\.(?:[a-z]{2,24}|\*))(:\d{1,5})?(/\S*)?$`)
)

// Last labels that make "word.ext" look like a hostname but are really file names or code.
var notTLD = map[string]bool{
	"txt": true, "html": true, "htm": true, "php": true, "js": true, "json": true, "xml": true, "pdf": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "md": true, "env": true, "git": true,
	"zip": true, "log": true, "css": true, "yml": true, "yaml": true, "asp": true, "aspx": true, "jsp": true,
	"exe": true, "apk": true, "ipa": true, "rb": true, "conf": true, "ini": true,
	"bak": true, "sql": true, "csv": true, "ts": true, "map": true, "lock": true, "toml": true, "sol": true,
}

// Hosts shared by many tenants: a reference to them is never the program's own web asset.
var sharedHosts = map[string]bool{
	"github.com": true, "www.github.com": true, "gitlab.com": true, "bitbucket.org": true,
	"storage.googleapis.com": true, "play.google.com": true, "apps.apple.com": true, "itunes.apple.com": true,
	"chrome.google.com": true, "chromewebstore.google.com": true, "addons.mozilla.org": true,
	"npmjs.com": true, "www.npmjs.com": true, "pypi.org": true, "hub.docker.com": true,
	"marketplace.visualstudio.com": true, "s3.amazonaws.com": true, "drive.google.com": true,
	"docs.google.com": true, "medium.com": true, "twitter.com": true, "x.com": true, "linkedin.com": true,
	"www.linkedin.com": true, "facebook.com": true, "www.facebook.com": true, "youtube.com": true, "www.youtube.com": true,
	"hackerone.com": true, "bugcrowd.com": true, "intigriti.com": true, "yeswehack.com": true,
	"e.g": true, "i.e": true,
}

// ParseLine turns one free-text scope line into scopes. typeHint is the entry's `type` (may be any
// label); eligible says whether the line came from an in-scope or out-of-scope list.
func ParseLine(raw, typeHint string, eligible bool) []platform.Scope {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	original := collapse(raw)
	target := raw
	// Pasted TSV rows ("www.example.com\tOur website."): the target is the first column.
	if strings.Contains(raw, "\t") {
		cols := strings.Split(strings.TrimSpace(raw), "\t")
		first := collapse(cols[0])
		switch strings.ToLower(first) {
		case "host", "hostname", "domain", "asset", "target", "url", "scope", "asset name":
			return nil
		}
		target = first
	}
	target = collapse(target)

	var out []platform.Scope
	if loc := exclusionRe.FindStringIndex(target); eligible && loc != nil {
		incl := strings.TrimSpace(target[:loc[0]])
		excl := strings.TrimRight(strings.TrimSpace(target[loc[1]:]), ").")
		if incl != "" {
			out = append(out, parseSegment(incl, typeHint, true, original)...)
		}
		if hosts := hostList(excl, typeHint, false); hosts != nil {
			for i := range hosts {
				hosts[i].Description = original
			}
			out = append(out, hosts...)
		}
		if len(out) > 0 {
			return out
		}
	}
	return parseSegment(target, typeHint, eligible, original)
}

func parseSegment(seg, typeHint string, eligible bool, original string) []platform.Scope {
	scopes := rewriteWildcard(seg, typeHint, eligible)
	if scopes == nil {
		scopes = hostList(seg, typeHint, eligible)
	}
	if scopes == nil {
		if m := labelPrefixRe.FindStringSubmatch(seg); m != nil {
			scopes = hostList(m[1], typeHint, eligible)
		}
	}
	// Looser guesses only for in-scope lines: on out-of-scope lines a host mentioned in prose is
	// often the program's own in-scope domain ("systems not owned by example.com").
	if scopes == nil && !eligible {
		if m := suchAsHostsRe.FindStringSubmatch(seg); m != nil {
			scopes = hostList(m[1], typeHint, eligible)
		}
	}
	if scopes == nil && eligible {
		if m := parenHostsRe.FindStringSubmatch(seg); m != nil {
			scopes = hostList(m[1], typeHint, eligible)
		}
	}
	if scopes == nil && eligible {
		if m := leadingHostRe.FindStringSubmatch(seg); m != nil {
			if s, ok := hostScope(m[1], typeHint, eligible); ok {
				scopes = []platform.Scope{s}
			}
		}
	}
	if scopes == nil {
		return []platform.Scope{{
			Identifier:  seg,
			Type:        hintType(typeHint, seg),
			Eligible:    eligible,
			Description: descIfDifferent(seg, original),
		}}
	}
	for i := range scopes {
		scopes[i].Description = descIfDifferent(scopes[i].Identifier, original)
	}
	return scopes
}

func rewriteWildcard(seg, typeHint string, eligible bool) []platform.Scope {
	if m := subdomainsOfRe.FindStringSubmatch(seg); m != nil {
		if s, ok := hostScope("*."+strings.TrimPrefix(m[1], "*."), typeHint, eligible); ok {
			return []platform.Scope{s}
		}
	}
	if m := underscoreWildRe.FindStringSubmatch(seg); m != nil {
		if s, ok := hostScope("*."+m[1], typeHint, eligible); ok {
			return []platform.Scope{s}
		}
	}
	if m := hostsAndSubsRe.FindStringSubmatch(seg); m != nil {
		list := leadInRe.ReplaceAllString(trailingNounsRe.ReplaceAllString(m[1], ""), "")
		hosts := hostList(list, typeHint, eligible)
		if hosts == nil {
			return nil
		}
		return append(hosts, wildcardsFor(hosts, typeHint, eligible)...)
	}
	return nil
}

// wildcardsFor returns *.host for each plain host, skipping www. and hosts already covered by
// another wildcard in the list ("kindo.ai, app.kindo.ai and all subdomains" -> just *.kindo.ai).
func wildcardsFor(hosts []platform.Scope, typeHint string, eligible bool) []platform.Scope {
	var bases []string
	for _, h := range hosts {
		if h.Type != platform.AssetURL && h.Type != platform.AssetAPI {
			continue
		}
		if strings.Contains(h.Identifier, "/") {
			continue
		}
		bases = append(bases, strings.TrimPrefix(h.Identifier, "www."))
	}
	var out []platform.Scope
	for _, b := range bases {
		covered := false
		for _, o := range bases {
			if o != b && strings.HasSuffix(b, "."+o) {
				covered = true
			}
		}
		if covered {
			continue
		}
		if w, ok := hostScope("*."+b, typeHint, eligible); ok {
			out = append(out, w)
		}
	}
	return out
}

// hostList returns scopes when seg is nothing but hosts/URLs/wildcards (optionally separated by
// commas, "and", " / ", and each optionally followed by a "(note)"), else nil.
func hostList(seg, typeHint string, eligible bool) []platform.Scope {
	if m := trailingParenRe.FindStringSubmatch(strings.TrimSpace(seg)); m != nil {
		seg = m[1]
	}
	var out []platform.Scope
	for _, part := range separatorRe.Split(seg, -1) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if m := trailingParenRe.FindStringSubmatch(part); m != nil {
			part = m[1]
		}
		for _, tok := range strings.Fields(part) {
			s, ok := hostScope(tok, typeHint, eligible)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
	}
	return out
}

// hostScope classifies a single token, reporting false when it isn't host/URL-shaped.
func hostScope(tok, typeHint string, eligible bool) (platform.Scope, bool) {
	tok = strings.Trim(tok, "\"'`<>()[]")
	tok = strings.TrimRight(tok, ".,;:")
	if strings.HasPrefix(tok, ".") {
		tok = "*" + tok // ".example.com" means the domain and its subdomains
	}
	m := tokenRe.FindStringSubmatch(tok)
	if m == nil {
		return platform.Scope{}, false
	}
	scheme, host, port, path := m[1], strings.ToLower(m[2]), m[3], m[4]
	labels := strings.Split(host, ".")
	if notTLD[labels[len(labels)-1]] {
		return platform.Scope{}, false
	}
	path = strings.TrimSuffix(strings.TrimSuffix(path, "*"), "/")
	ident := host + port + path
	if scheme != "" {
		ident = strings.ToLower(scheme) + "://" + ident
	}
	s := platform.Scope{Identifier: ident, Eligible: eligible}
	hint := strings.ToLower(typeHint)
	bare := strings.TrimPrefix(host, "*.")
	switch {
	case (bare == "github.com" || bare == "gitlab.com" || bare == "bitbucket.org") && path != "":
		s.Type = platform.AssetSource
	case bare == "play.google.com":
		s.Type = platform.AssetAndroid
	case bare == "apps.apple.com" || bare == "itunes.apple.com":
		s.Type = platform.AssetIOS
	case sharedHosts[bare]:
		s.Type = platform.AssetOther
	case scheme == "" && path == "" && len(labels) >= 3 && (labels[0] == "com" || labels[0] == "org" || labels[0] == "net"):
		// Reverse-DNS app id (com.example.app).
		s.Type = platform.AssetAndroid
		if strings.Contains(hint, "ios") || strings.Contains(hint, "apple") {
			s.Type = platform.AssetIOS
		}
	case strings.Contains(host, "*"):
		s.Type = platform.AssetWildcard
	case strings.Contains(hint, "api"):
		s.Type = platform.AssetAPI
	default:
		s.Type = platform.AssetURL
	}
	return s, true
}

// hintType types a line that isn't a host from its free-form type label.
func hintType(typeHint, text string) platform.AssetType {
	h := strings.ToLower(typeHint)
	switch {
	case strings.Contains(h, "hardware"), strings.Contains(h, "iot"), strings.Contains(h, "device"), strings.Contains(h, "firmware"):
		return platform.AssetHardware
	case strings.Contains(h, "android"):
		return platform.AssetAndroid
	case strings.Contains(h, "ios"):
		return platform.AssetIOS
	case strings.Contains(h, "source"):
		return platform.AssetSource
	}
	if t := platform.DetectAssetType("", text); t == platform.AssetAndroid || t == platform.AssetIOS {
		return t
	}
	return platform.AssetOther
}

func descIfDifferent(ident, original string) string {
	if ident == original {
		return ""
	}
	return original
}

func collapse(s string) string { return strings.TrimSpace(spaceRe.ReplaceAllString(s, " ")) }

var typeRank = map[platform.AssetType]int{
	platform.AssetWildcard: 5, platform.AssetAPI: 4, platform.AssetURL: 3,
	platform.AssetSource: 2, platform.AssetAndroid: 2, platform.AssetIOS: 2, platform.AssetHardware: 2,
	platform.AssetOther: 1,
}

func dedupScopes(in []platform.Scope) []platform.Scope {
	type key struct {
		eligible bool
		ident    string
	}
	idx := map[key]int{}
	out := make([]platform.Scope, 0, len(in))
	for _, s := range in {
		k := key{s.Eligible, strings.ToLower(s.Identifier)}
		if i, ok := idx[k]; ok {
			if typeRank[s.Type] > typeRank[out[i].Type] {
				out[i].Type = s.Type
			}
			if out[i].Description == "" {
				out[i].Description = s.Description
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Identifier != out[j].Identifier {
			return out[i].Identifier < out[j].Identifier
		}
		return out[i].Eligible && !out[j].Eligible
	})
	return out
}
