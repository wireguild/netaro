package master

import (
	"net/http"

	"github.com/wireguild/netaro/internal/membudget"
)

// Reserve before parsing the form. Waiting with an already parsed request
// would retain the full list and its URL-encoded copy in every handler.
func (n *Master) beginImport(s membudget.State) bool {
	limit := int32(4)

	switch {
	case s.Level >= membudget.Defer:
		return false
	case s.Level >= membudget.Trim || s.Total > 0 && s.Total <= 512<<20:
		limit = 1
	case s.Total > 0 && s.Total <= 1024<<20:
		limit = 2
	}

	for {
		active := n.imports.Load()
		if active >= limit {
			return false
		}

		if n.imports.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

func (n *Master) endImport() { n.imports.Add(-1) }

func listBudget() int64 {
	s := membudget.Current()
	if s.Total == 0 {
		return 1 << 60
	}

	return max(8<<20, min(s.Total/6, s.Available/3))
}

func (n *Master) admitList(w http.ResponseWriter) bool {
	if n.beginImport(membudget.Current()) {
		return true
	}

	w.Header().Set("Retry-After", "5")
	http.Error(w, "list import busy", http.StatusServiceUnavailable)

	return false
}
