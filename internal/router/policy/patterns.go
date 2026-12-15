package policy

import (
	"regexp"
	"strings"
)

// Pattern tags prefix domain matchers in normalized routing lists.
const (
	PatternExact     = "full"
	PatternSubdomain = "sub"
	PatternExclude   = "exclude"
	PatternKeyword   = "keyword"
	PatternRegexp    = "regexp"
)

type patterns struct {
	exact, exclude, sub map[string]bool
	keywords            []string
	regex               []*regexp.Regexp
}

func compilePatterns(values []string) *patterns {
	var p *patterns

	for _, v := range values {
		k, t, ok := strings.Cut(v, ":")
		if !ok {
			continue
		}

		if p == nil {
			p = &patterns{sub: map[string]bool{}, exact: map[string]bool{}, exclude: map[string]bool{}}
		}

		switch k {
		case PatternSubdomain:
			p.sub[t] = true
		case PatternExclude:
			p.exclude[t] = true
		case PatternExact:
			p.exact[t] = true
		case PatternKeyword:
			p.keywords = append(p.keywords, t)
		case PatternRegexp:
			if re, e := regexp.Compile(t); e == nil {
				p.regex = append(p.regex, re)
			}
		}
	}

	return p
}

func (p *patterns) match(name string) (bool, bool) {
	if p == nil {
		return false, false
	}

	hasSub := false

	for suffix := name; suffix != ""; {
		if suffix != name && p.sub[suffix] {
			hasSub = true
		}

		if p.exclude[suffix] {
			return false, true
		}

		_, suffix, _ = strings.Cut(suffix, ".")
	}

	if hasSub || p.exact[name] {
		return true, true
	}

	for _, k := range p.keywords {
		if strings.Contains(name, k) {
			return true, true
		}
	}

	for _, re := range p.regex {
		if re.MatchString(name) {
			return true, true
		}
	}

	return false, false
}
