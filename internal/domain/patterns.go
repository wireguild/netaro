package domain

import (
	"iter"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	subPattern       = "sub"
	domainPattern    = "domain"
	fullPattern      = "full"
	subdomainPattern = "subdomain"
	keywordPattern   = "keyword"
	suffixPattern    = "suffix"
	regexpPattern    = "regexp"
	excludePattern   = "exclude"
	exactPattern     = "exact"
)

func IsPattern(line string) bool {
	kind, _, _ := strings.Cut(line, ":")
	switch kind {
	case domainPattern, subdomainPattern, subPattern, fullPattern, exactPattern, keywordPattern, suffixPattern, regexpPattern, excludePattern:
		return strings.Contains(line, ":")
	}

	return false
}

func (p PolicyConfig) HasPatterns() bool {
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
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "\r\n\x00") {
		return nil, ErrInvalid
	}

	if kind == regexpPattern {
		re, err := regexp.Compile(value)
		if err != nil {
			return nil, err
		}

		return re.MatchString, nil
	}

	value = strings.ToLower(value)

	switch kind {
	case keywordPattern:
		return func(s string) bool { return strings.Contains(s, value) }, nil
	case suffixPattern:
		return func(s string) bool { return strings.HasSuffix(s, value) }, nil
	}

	for label := range strings.SplitSeq(value, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, ErrInvalid
		}

		for _, r := range label {
			if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return nil, ErrInvalid
			}
		}
	}

	return func(s string) bool {
		if s == value {
			return kind != subPattern && kind != subdomainPattern
		}

		dot := len(s) - len(value) - 1

		return kind != fullPattern && kind != exactPattern && dot >= 0 && s[dot] == '.' && strings.HasSuffix(s, value)
	}, nil
}

type nameRule struct {
	pattern string
	matches func(string) bool
}

// NameRules indexes labels for parent suffix lookups without allocating substrings.
// Retain original selectors so overlapping and mixed-case rules get their own bindings.
type NameRules struct {
	domains, exact, sub, suffix, keywords map[string][]string
	exclude                               map[string]bool
	regex                                 []nameRule
}

func (p PolicyConfig) NameRules() NameRules {
	m := NameRules{exclude: map[string]bool{}}

	for key := range p.Domains {
		kind, value, _ := strings.Cut(key, ":")
		if !IsPattern(key) {
			continue
		}

		if kind == regexpPattern {
			if fn, err := CompilePattern(key); err == nil {
				m.regex = append(m.regex, nameRule{key, fn})
			}

			continue
		}

		value = strings.ToLower(value)

		var dst *map[string][]string

		switch kind {
		case excludePattern:
			m.exclude[value] = true
			continue
		case domainPattern:
			dst = &m.domains
		case subPattern, subdomainPattern:
			dst = &m.sub
		case fullPattern, exactPattern:
			dst = &m.exact
		case suffixPattern:
			dst = &m.suffix
		case keywordPattern:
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
		if !emit(m.exact[name]) {
			return
		}

		for part := name; ; {
			if !emit(m.domains[part]) || (part != name && !emit(m.sub[part])) {
				return
			}

			rest, ok := parentName(part)
			if !ok {
				break
			}

			part = rest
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
	for range m.Matching(name) {
		return true
	}

	return false
}

// LearnedPrefix isolates observed answers by policy, generation and resolver.
func (p Resource) LearnedPrefix() string {
	return p.DNSKey("learn:" + p.ID + ":" + strconv.Itoa(p.Generation) + ":")
}

func (p Resource) ResolveForTrace(answers map[string]DNSAnswer, now int64) (PolicyConfig, bool) {
	config, ok := p.PolicyConfig.ResolveForTrace(answers, now)
	if !ok {
		return config, false
	}

	p.PolicyConfig = config
	p.ApplyLearned(answers, now)

	return p.PolicyConfig, p.DomainsReady()
}

func (p Resource) ApplyLearned(answers map[string]DNSAnswer, now int64) {
	if len(answers) == 0 || !p.HasPatterns() {
		return
	}

	m := p.NameRules()

	var patterns []string

	prefix := p.LearnedPrefix()
	for key, a := range answers {
		rest, ok := strings.CutPrefix(key, prefix)

		_, name, _ := strings.Cut(rest, ":")

		if !ok || a.Until <= now || a.Until > now+int64(p.DNSLifetime()) {
			continue
		}

		patterns = patterns[:0]

		for key := range m.Matching(name) {
			patterns = append(patterns, key)
		}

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
				if !detached {
					dst := make([]string, len(ips), len(ips)+min(16, len(a.Addresses)))
					copy(dst, ips)
					ips = dst
					detached = true
				}

				p.Domains[name] = append(ips, raw)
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
