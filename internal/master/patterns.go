package master

import (
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

func expand(entries, names string) (string, error) {
	var selected []string

	patterns := map[string][]string{}
	order := map[string]int{}

	for line := range strings.SplitSeq(entries, "\n") {
		if !domain.IsPattern(line) {
			continue
		}

		if _, err := domain.CompilePattern(line); err != nil {
			return "", err
		}

		order[line] = len(order)
		patterns[line] = nil
	}

	matcher := (domain.PolicyConfig{Domains: patterns}).NameRules()
	byPattern := map[string][]string{}

	for name := range strings.FieldsSeq(strings.ToLower(names)) {
		if !validHost(name) {
			return "", domain.ErrInvalid
		}

		first := ""
		for key := range matcher.Matching(name) {
			if first == "" || order[key] < order[first] {
				first = key
			}
		}

		if first != "" {
			if numericListName(name) {
				return "", domain.ErrInvalid
			}

			byPattern[first] = append(byPattern[first], name)
		}
	}

	for line := range strings.SplitSeq(entries, "\n") {
		if !domain.IsPattern(line) {
			selected = append(selected, line)
			continue
		}

		kind, name, _ := strings.Cut(line, ":")
		switch kind {
		case domain.PatternDomain, domain.PatternFull, domain.PatternExact:
			name = strings.ToLower(name)
			if !matcher.Excluded(name) {
				// A numeric name would lose its DNS selector in a static list.
				if numericListName(name) {
					return "", domain.ErrInvalid
				}

				if validHost(name) {
					selected = append(selected, name)
				} else if kind != domain.PatternDomain {
					// Exact names cannot be replaced by matching subdomains.
					return "", domain.ErrInvalid
				}
			}
		}

		selected = append(selected, byPattern[line]...)
	}

	return listEntries(strings.Join(selected, "\n"))
}

func selectList(entries, query, names string, static bool) (string, error) {
	if query = strings.TrimSpace(query); query != "" {
		var matches []string

		for line := range strings.SplitSeq(entries, "\n") {
			if strings.Contains(line, query) {
				matches = append(matches, line)
			}
		}

		entries = strings.Join(matches, "\n")
	}

	if entries == "" {
		return "", domain.ErrInvalid
	}

	if static {
		return expand(entries, names)
	}

	return entries, nil
}

func (n *Master) expandList(w http.ResponseWriter, r *http.Request, v routeList) {
	var entries string
	if err := n.ListVersion(r.Context(), v.ID, v.Updated).Scan(&entries); err != nil {
		http.Error(w, "stale", http.StatusConflict)
		return
	}

	resolved, err := selectList(entries, r.PostForm.Get("filter"), v.Entries, r.PostForm.Get("dynamic") != formYes)
	if err != nil {
		http.Error(w, "no matches or invalid names", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(resolved))
}
