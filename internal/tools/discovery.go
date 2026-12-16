package tools

import (
	"context"
	"strconv"
	"strings"
)

func RunAmassPassive(ctx context.Context, domain string, emit func(string) error) error {
	return RunLines(ctx, StreamOptions{Binary: "amass", Args: []string{"enum", "-passive", "-timeout", "2", "-d", domain}}, func(line string) error {
		for _, host := range ParseAmassLine(line, domain) {
			if err := emit(host); err != nil {
				return err
			}
		}
		return nil
	})
}

// ParseAmassLine extracts names under domain from one line of Amass v4
// output, which looks like "a.example.com (FQDN) --> node --> b.example.com (FQDN)".
// Plain one-name-per-line output (older versions) is accepted too.
func ParseAmassLine(line, domain string) []string {
	fields := strings.Fields(line)
	var out []string
	for i, f := range fields {
		if len(fields) > 1 && (i+1 >= len(fields) || fields[i+1] != "(FQDN)") {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(f), ".")
		if host == domain || strings.HasSuffix(host, "."+domain) {
			out = append(out, host)
		}
	}
	return out
}

func RunAlterx(ctx context.Context, hosts []string, limit int, emit func(string) error) error {
	if len(hosts) == 0 {
		return nil
	}
	return RunLines(ctx, StreamOptions{Binary: "alterx", Args: []string{"-silent", "-limit", strconv.Itoa(limit)}, Stdin: hosts}, emit)
}

// dnsxResolveArgs builds dnsx arguments that print only names that resolve,
// dropping answers that match the root domain's wildcard record.
func dnsxResolveArgs(wildcardDomain, resolvers string) []string {
	args := []string{"-silent", "-nc"}
	if wildcardDomain != "" {
		args = append(args, "-wd", wildcardDomain)
	}
	if resolvers != "" {
		args = append(args, "-r", resolvers)
	}
	return args
}

func RunDnsxBrute(ctx context.Context, domain, resolvers string, words []string, emit func(string) error) error {
	if len(words) == 0 {
		return nil
	}
	args := append(dnsxResolveArgs(domain, resolvers), "-d", domain, "-w", strings.Join(words, ","))
	return RunLines(ctx, StreamOptions{Binary: "dnsx", Args: args}, emit)
}

// RunDnsxResolve emits the hosts that resolve in DNS, ignoring wildcard answers
// for wildcardDomain.
func RunDnsxResolve(ctx context.Context, hosts []string, wildcardDomain, resolvers string, emit func(string) error) error {
	if len(hosts) == 0 {
		return nil
	}
	return RunLines(ctx, StreamOptions{Binary: "dnsx", Args: dnsxResolveArgs(wildcardDomain, resolvers), Stdin: hosts}, emit)
}
