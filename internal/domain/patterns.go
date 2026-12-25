package domain

import (
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
)

const (
	patternSub       = "sub"
	PatternDomain    = "domain"
	PatternFull      = "full"
	PatternSubdomain = "subdomain"
	PatternKeyword   = "keyword"
	PatternSuffix    = "suffix"
	PatternRegexp    = "regexp"
	patternExclude   = "exclude"
	PatternExact     = "exact"
)

func IsPattern(line string) bool {
	kind, _, _ := strings.Cut(line, ":")
	switch kind {
	case PatternDomain, PatternSubdomain, patternSub, PatternFull, PatternExact, PatternKeyword, PatternSuffix, PatternRegexp, patternExclude:
		return strings.Contains(line, ":")
	}

	return false
}

func (p PolicyConfig) HasPatterns() bool {
	for _, set := range p.RuleSets {
		if !set.Disabled {
			for _, part := range set.Parts {
				if part.Names {
					return true
				}
			}
		}
	}

	for name := range p.Domains {
		if IsPattern(name) {
			return true
		}
	}

	return false
}

func CompilePattern(line string) (func(string) bool, error) {
	if !IsPattern(line) {
		return nil, nil
	}

	kind, value, _ := strings.Cut(line, ":")
	if value == "" || len(value) > ascii.MaxDomainNameBytes || strings.ContainsAny(value, "\r\n\x00") {
		return nil, ErrInvalid
	}

	if kind == PatternRegexp {
		return compileNameExpression(value)
	}

	value = strings.ToLower(value)

	switch kind {
	case PatternKeyword:
		return func(s string) bool { return strings.Contains(s, value) }, nil
	case PatternSuffix:
		return func(s string) bool { return strings.HasSuffix(s, value) }, nil
	}

	if !validDomainLabels(value) {
		return nil, ErrInvalid
	}

	return func(s string) bool {
		if s == value {
			return kind != patternSub && kind != PatternSubdomain
		}

		dot := len(s) - len(value) - 1

		return kind != PatternFull && kind != PatternExact && dot >= 0 && s[dot] == '.' && strings.HasSuffix(s, value)
	}, nil
}

func validDomainLabels(value string) bool {
	// DNS labels here are canonical ASCII. Validate bytes in one pass.
	start := 0

	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if i == start {
				return false
			}
		case c == '.':
			if i == start || i-start > ascii.MaxDomainLabelBytes || value[i-1] == '-' {
				return false
			}

			start = i + 1
		default:
			return false
		}
	}

	return start < len(value) && len(value)-start <= ascii.MaxDomainLabelBytes && value[len(value)-1] != '-'
}

type nameRule struct {
	pattern string
	matches func(string) bool
}

// NameRules indexes labels for parent suffix lookups without allocating substrings.
// Retain original selectors so overlapping and mixed-case rules get their own bindings.
type NameRules struct {
	probe                                 bool // Enabled only on the local copy in Matches.
	indexes                               []*RouteIndex
	domains, exact, sub, suffix, keywords map[string][]string
	exclude                               map[string]bool
	regex                                 []nameRule
}

func (p PolicyConfig) NameRules() NameRules {
	m := NameRules{exclude: map[string]bool{}}
	seen := map[string]bool{}

	for _, set := range p.RuleSets {
		if set.Disabled {
			continue
		}

		for _, part := range set.Parts {
			if part.Names && part.Index != nil && !seen[part.Hash] {
				m.indexes = append(m.indexes, part.Index)
				seen[part.Hash] = true
			}
		}
	}

	for key := range p.Domains {
		kind, value, _ := strings.Cut(key, ":")
		if !IsPattern(key) {
			continue
		}

		if kind == PatternRegexp {
			if fn, err := CompilePattern(key); err == nil {
				m.regex = append(m.regex, nameRule{key, fn})
			}

			continue
		}

		value = strings.ToLower(value)

		var dst *map[string][]string

		switch kind {
		case patternExclude:
			m.exclude[value] = true
			continue
		case PatternDomain:
			dst = &m.domains
		case patternSub, PatternSubdomain:
			dst = &m.sub
		case PatternFull, PatternExact:
			dst = &m.exact
		case PatternSuffix:
			dst = &m.suffix
		case PatternKeyword:
			dst = &m.keywords
		default:
			continue
		}

		if *dst == nil {
			*dst = map[string][]string{}
		}

		(*dst)[value] = append((*dst)[value], key)
	}

	return m
}

func (m NameRules) Excluded(name string) bool {
	for len(m.exclude) > 0 {
		if m.exclude[name] {
			return true
		}

		rest, ok := parentName(name)
		if !ok {
			break
		}

		name = rest
	}

	return false
}

func parentName(name string) (string, bool) {
	_, rest, ok := strings.Cut(name, ".")
	return rest, ok
}

// Matching returns all selectors, including overlaps, after exclusions.
func (m NameRules) Matching(name string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if m.Excluded(name) {
			return
		}

		emit := func(keys []string) bool {
			for _, key := range keys {
				if !yield(key) {
					return false
				}
			}

			return true
		}

		if !m.matchLabels(name, yield, emit) {
			return
		}

		if len(m.suffix) > 0 {
			for i := range name {
				if !emit(m.suffix[name[i:]]) {
					return
				}
			}
		}

		if !m.matchKeywords(name, emit) {
			return
		}

		for _, rule := range m.regex {
			if rule.matches(name) && !yield(rule.pattern) {
				return
			}
		}
	}
}

func (m NameRules) matchLabels(name string, yield func(string) bool, emit func([]string) bool) bool {
	for _, idx := range m.indexes {
		if idx.exact.contains(name) {
			if m.probe {
				yield("")
				return false
			}

			if !yield(PatternExact + ":" + name) {
				return false
			}

			break
		}
	}

	if !emit(m.exact[name]) {
		return false
	}

	for part := name; ; {
		for _, idx := range m.indexes {
			if idx.suffix.contains(part) {
				if m.probe {
					yield("")
					return false
				}

				if !yield(PatternDomain + ":" + part) {
					return false
				}

				break
			}
		}

		if !emit(m.domains[part]) || (part != name && !emit(m.sub[part])) {
			return false
		}

		rest, ok := parentName(part)
		if !ok {
			break
		}

		part = rest
	}

	return true
}

func (m NameRules) matchKeywords(name string, emit func([]string) bool) bool {
	if len(m.keywords) > 0 {
		for i := range name {
			for j := i + 1; j <= len(name); j++ {
				word := name[i:j]
				if keys := m.keywords[word]; len(keys) > 0 && strings.Index(name, word) == i && !emit(keys) {
					return false
				}
			}
		}
	}

	return true
}

func (m NameRules) Matches(name string) bool {
	m.probe = true
	for range m.Matching(name) {
		return true
	}

	return false
}

// LearnedPrefix isolates observed answers by policy, generation and resolver.
func (p Resource) LearnedPrefix() LearnedScope {
	return LearnedScope{Policy: p.ID, Resolver: p.DNSKey(""), Generation: p.Generation}
}

func (p Resource) ResolveForTrace(answers map[DNSAnswerKey]DNSAnswer, now int64) (PolicyConfig, bool) {
	config, ok := p.PolicyConfig.ResolveForTrace(answers, now)
	if !ok {
		return config, false
	}

	p.PolicyConfig = config

	if p.Domains == nil && p.HasPatterns() {
		p.Domains = map[string][]string{}
	}

	p.ApplyLearned(answers, now)
	p.RuleSets = maps.Clone(p.RuleSets)

	for key, set := range p.RuleSets {
		if len(set.Parts) != 0 && !set.Disabled {
			set.Targets = append(slices.Clone(set.Targets), set.BoundSelectors(p.Domains)...)
			p.RuleSets[key] = set
		}
	}

	return p.PolicyConfig, p.DomainsReady()
}

func (p Resource) ApplyLearned(answers map[DNSAnswerKey]DNSAnswer, now int64) {
	if len(answers) == 0 || !p.HasPatterns() {
		return
	}

	p.ApplyLearnedWithRules(answers, now, p.NameRules())
}

// ApplyLearnedWithRules binds answers using the active selectors compiled
// before unobserved list patterns were omitted from the writable domain map.
func (p Resource) ApplyLearnedWithRules(answers map[DNSAnswerKey]DNSAnswer, now int64, m NameRules) {
	prefix := p.LearnedPrefix()
	limit := now + int64(p.DNSLifetime())

	var (
		selectors [4]string
		singles   []string
	)

	for key, a := range answers {
		ok := key.Scope == prefix

		name := key.Name

		if !ok || a.Until <= now || a.Until > limit {
			continue
		}

		patterns := slices.AppendSeq(selectors[:0], m.Matching(name))
		if len(patterns) == 0 {
			continue
		}
		// The initial slice can belong to the stored policy or resolver cache.
		detached := false

		for _, raw := range a.Addresses {
			ip, e := netip.ParseAddr(raw)
			if e != nil || !ValidIP(ip) || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				continue
			}

			if ips := p.Domains[name]; !slices.Contains(ips, raw) {
				if len(ips) == 0 && len(a.Addresses) == 1 {
					// Pack single-host answers without aliasing the resolver
					// cache or allocating one backing array per name.
					if len(singles) == 0 {
						singles = make([]string, min(len(answers), 256))
					}

					singles[0] = raw
					p.Domains[name] = singles[:1:1]
					singles = singles[1:]
				} else {
					if !detached {
						dst := make([]string, len(ips), len(ips)+min(16, len(a.Addresses)))
						copy(dst, ips)
						ips = dst
						detached = true
					}

					p.Domains[name] = append(ips, raw)
				}
			}

			for _, pattern := range patterns {
				p.Domains[pattern] = append(p.Domains[pattern], raw)
			}
		}
	}

	for k, v := range p.Domains {
		if IsPattern(k) {
			slices.Sort(v)
			p.Domains[k] = slices.Compact(v)
		}
	}
}
