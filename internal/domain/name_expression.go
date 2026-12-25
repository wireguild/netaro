package domain

import (
	"regexp"
	"regexp/syntax"
	"strings"
)

// Imported geosite rules often describe a finite family of ASCII labels,
// e.g. (^|\.)cdn[0-9]{2}\.example$. Keep the original selector for bindings.
func compileNameExpression(expr string) (func(string) bool, error) {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}

	literal := requiredLiteral(tree)
	if strings.HasPrefix(expr, `(^|\.)`) && tree.Op == syntax.OpConcat && len(tree.Sub) >= 3 &&
		tree.Sub[0].Op == syntax.OpCapture && tree.Sub[len(tree.Sub)-1].Op == syntax.OpEndText {
		budget := 512

		forms := expandLabels(tree.Sub[1:len(tree.Sub)-1], []labelForm{nil}, &budget)
		if len(forms) > 0 {
			return func(name string) bool {
				if !strings.Contains(name, literal) {
					return false
				}

				for _, form := range forms {
					if form.matches(name) {
						return true
					}
				}

				return false
			}, nil
		}
	}

	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}

	if literal == "" {
		return re.MatchString, nil
	}

	return func(name string) bool { return strings.Contains(name, literal) && re.MatchString(name) }, nil
}

// Only descend into mandatory subexpressions. Folded and non-ASCII literals
// cannot be checked bytewise (invalid UTF-8 also matches RuneError).
func requiredLiteral(r *syntax.Regexp) string {
	switch r.Op {
	case syntax.OpLiteral:
		if r.Flags&syntax.FoldCase != 0 {
			return ""
		}

		for _, c := range r.Rune {
			if c >= 128 {
				return ""
			}
		}

		return string(r.Rune)
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiteral(r.Sub[0])
	case syntax.OpRepeat:
		if r.Min > 0 {
			return requiredLiteral(r.Sub[0])
		}
	case syntax.OpConcat:
		var best string
		for _, sub := range r.Sub {
			if s := requiredLiteral(sub); len(s) > len(best) {
				best = s
			}
		}

		return best
	}

	return ""
}

type (
	asciiSet  [2]uint64
	labelForm []asciiSet
)

func (f labelForm) matches(name string) bool {
	start := len(name) - len(f)
	if start < 0 || start > 0 && name[start-1] != '.' {
		return false
	}

	for i, set := range f {
		c := name[start+i]
		if c >= 128 || set[c/64]&(1<<(c%64)) == 0 {
			return false
		}
	}

	return true
}

// Bound expansion even for nested optional groups. A nil result falls back
// to Go's regexp engine for the entire expression, never a partial match.
func expandLabels(nodes []*syntax.Regexp, forms []labelForm, budget *int) []labelForm {
	for _, r := range nodes {
		*budget -= len(forms)
		if *budget < 0 || len(forms) == 0 {
			return nil
		}

		switch r.Op {
		case syntax.OpEmptyMatch:
			continue
		case syntax.OpAlternate:
			var choices []labelForm

			for _, branch := range r.Sub {
				matches := expandLabels([]*syntax.Regexp{branch}, forms, budget)
				if len(matches) == 0 {
					return nil
				}

				choices = append(choices, matches...)
			}

			forms = choices
		case syntax.OpCapture, syntax.OpConcat:
			forms = expandLabels(r.Sub, forms, budget)
		case syntax.OpQuest, syntax.OpRepeat:
			forms = repeatLabels(r, forms, budget)
		case syntax.OpLiteral, syntax.OpCharClass:
			forms = appendLabels(r, forms, budget)
		default:
			return nil
		}
	}

	return forms
}

func repeatLabels(r *syntax.Regexp, forms []labelForm, budget *int) []labelForm {
	lo, hi := r.Min, r.Max
	if r.Op == syntax.OpQuest {
		lo, hi = 0, 1
	}

	if hi < 0 || hi > 32 {
		return nil
	}

	var out []labelForm

	for i := 0; i <= hi; i++ {
		if i >= lo {
			out = append(out, forms...)
		}

		if i < hi {
			forms = expandLabels(r.Sub, forms, budget)
			if len(forms) == 0 {
				return nil
			}
		}
	}

	return out
}

func appendLabels(r *syntax.Regexp, forms []labelForm, budget *int) []labelForm {
	if r.Flags&syntax.FoldCase != 0 {
		return nil
	}

	var tail labelForm

	if r.Op == syntax.OpLiteral {
		for _, c := range r.Rune {
			if c >= 128 {
				return nil
			}

			var set asciiSet

			set[c/64] = 1 << (c % 64)
			tail = append(tail, set)
		}
	} else {
		var set asciiSet

		for i := 0; i < len(r.Rune); i += 2 {
			if r.Rune[i+1] >= 128 {
				return nil
			}

			for c := r.Rune[i]; c <= r.Rune[i+1]; c++ {
				set[c/64] |= 1 << (c % 64)
			}
		}

		tail = labelForm{set}
	}

	next := make([]labelForm, len(forms))
	for i, f := range forms {
		*budget -= len(f) + len(tail)
		if *budget < 0 {
			return nil
		}

		next[i] = append(f[:len(f):len(f)], tail...)
	}

	return next
}
