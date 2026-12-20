// Package rules parses and matches routing rules.
//
// A rule's match is one of:
//
//	corp.example.com   that domain and every subdomain
//	*.example.com      wildcard (* = anything, ? = one character)
//	10.0.0.0/8         an IPv4 or IPv6 range
//	203.0.113.7        a single address
//
// URLs are accepted and reduced to their host.
package rules

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"vpnswitchboard/internal/config"
)

type Kind string

const (
	KindDomain   Kind = "domain"
	KindWildcard Kind = "wildcard"
	KindNetwork  Kind = "network"
)

type Rule struct {
	Kind    Kind
	Pattern string       // normalized match text
	Prefix  netip.Prefix // KindNetwork only
	Via     config.Via
	Lock    bool // never fall back to another path
	re      *regexp.Regexp
}

var (
	labelRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`)
	globRE  = regexp.MustCompile(`^[a-z0-9_*?.-]+$`)
)

// Normalize validates one match string and returns its kind and canonical form.
func Normalize(raw string) (Kind, string, netip.Prefix, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", "", netip.Prefix{}, fmt.Errorf("empty rule")
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		return KindNetwork, p.String(), p, nil
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		p := netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		return KindNetwork, p.Addr().String(), p, nil
	}

	// URL or host:port → host. Without a scheme "?" is a wildcard, not a query.
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
		if j := strings.IndexAny(s, "/?#"); j >= 0 {
			s = s[:j]
		}
	} else if j := strings.IndexByte(s, '/'); j >= 0 {
		s = s[:j]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s[:i], ":") {
		s = s[:i]
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		p := netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		return KindNetwork, p.Addr().String(), p, nil
	}
	s = strings.Trim(s, ".")

	if strings.ContainsAny(s, "*?") {
		if !globRE.MatchString(s) || strings.Trim(s, "*?.") == "" {
			return "", "", netip.Prefix{}, fmt.Errorf("%q is not a valid wildcard pattern", raw)
		}
		return KindWildcard, s, netip.Prefix{}, nil
	}
	if len(s) > 253 {
		return "", "", netip.Prefix{}, fmt.Errorf("%q is too long for a domain", raw)
	}
	numeric := true
	for _, label := range strings.Split(s, ".") {
		if !labelRE.MatchString(label) {
			return "", "", netip.Prefix{}, fmt.Errorf("%q is not a valid domain, IP address or range", raw)
		}
		if strings.Trim(label, "0123456789") != "" {
			numeric = false
		}
	}
	if numeric {
		return "", "", netip.Prefix{}, fmt.Errorf("%q is not a valid IP address or range", raw)
	}
	return KindDomain, s, netip.Prefix{}, nil
}

func globToRegexp(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range glob {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// Set is a compiled rule list.
type Set struct {
	domains  map[string]Rule
	globs    []Rule
	networks []Rule // sorted most specific first
}

// Compile builds a Set, skipping disabled rules. Invalid rules are reported and skipped.
func Compile(list []config.Rule) (*Set, []error) {
	s := &Set{domains: map[string]Rule{}}
	var errs []error
	for i, r := range list {
		if r.Disabled {
			continue
		}
		kind, pattern, prefix, err := Normalize(r.Match)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %d: %w", i+1, err))
			continue
		}
		if r.Via == "" { // whether the path exists is checked with the config
			errs = append(errs, fmt.Errorf("rule %d (%s): choose where it goes", i+1, r.Match))
			continue
		}
		s.add(Rule{Kind: kind, Pattern: pattern, Prefix: prefix, Via: r.Via, Lock: r.Lock})
	}
	s.sortNetworks()
	return s, errs
}

func (s *Set) add(r Rule) {
	switch r.Kind {
	case KindDomain:
		if _, exists := s.domains[r.Pattern]; !exists {
			s.domains[r.Pattern] = r
		}
	case KindWildcard:
		r.re = globToRegexp(r.Pattern)
		s.globs = append(s.globs, r)
	case KindNetwork:
		s.networks = append(s.networks, r)
	}
}

func (s *Set) sortNetworks() {
	sort.SliceStable(s.networks, func(i, j int) bool { return s.networks[i].Prefix.Bits() > s.networks[j].Prefix.Bits() })
}

// WithDomains returns a copy with extra domain rules added (lower priority than existing ones).
func (s *Set) WithDomains(domains []string, via config.Via) *Set {
	out := &Set{domains: make(map[string]Rule, len(s.domains)+len(domains)), globs: s.globs, networks: s.networks}
	for k, v := range s.domains {
		out.domains[k] = v
	}
	for _, d := range domains {
		if kind, pattern, _, err := Normalize(d); err == nil && kind == KindDomain {
			if _, exists := out.domains[pattern]; !exists {
				out.domains[pattern] = Rule{Kind: KindDomain, Pattern: pattern, Via: via}
			}
		}
	}
	return out
}

// LookupDomain finds the rule for a DNS name: the longest matching domain suffix wins,
// then wildcards in list order.
func (s *Set) LookupDomain(name string) (Rule, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for h := name; h != ""; {
		if r, ok := s.domains[h]; ok {
			return r, true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	for _, g := range s.globs {
		if g.re.MatchString(name) {
			return g, true
		}
	}
	return Rule{}, false
}

// MatchDomain is LookupDomain returning just the path and the rule's pattern.
func (s *Set) MatchDomain(name string) (config.Via, string, bool) {
	r, ok := s.LookupDomain(name)
	return r.Via, r.Pattern, ok
}

// LookupAddr finds the most specific network rule containing addr.
func (s *Set) LookupAddr(addr netip.Addr) (Rule, bool) {
	addr = addr.Unmap()
	for _, n := range s.networks {
		if n.Prefix.Contains(addr) {
			return n, true
		}
	}
	return Rule{}, false
}

// MatchAddr is LookupAddr returning just the path and the rule's pattern.
func (s *Set) MatchAddr(addr netip.Addr) (config.Via, string, bool) {
	r, ok := s.LookupAddr(addr)
	return r.Via, r.Pattern, ok
}

// Networks returns the network rules, most specific first.
func (s *Set) Networks() []Rule { return s.networks }
