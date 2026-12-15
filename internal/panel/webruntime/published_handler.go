package webruntime

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

type handlerRevision struct {
	config Config
	http.Handler
}

// publishedHandler keeps each request on one published listener revision.
type publishedHandler struct {
	dir       string
	transport http.RoundTripper
	mu        sync.Mutex
	active    atomic.Pointer[handlerRevision]
}

func newPublishedHandler(dir string, cfg Config, transport http.RoundTripper) *publishedHandler {
	h := &publishedHandler{dir: dir, transport: transport}
	h.active.Store(&handlerRevision{config: cfg, Handler: Handler(cfg.Base, transport)})

	return h
}

// ServeHTTP dispatches r to the published handler.
func (h *publishedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	revision := h.active.Load()
	// A request to a newly published base path can arrive before the polling
	// interval elapses. Refresh before deciding that its path is unknown.
	if !belongsToSite(revision.config.Base, r.URL.Path) {
		_ = h.refresh()
		revision = h.active.Load()
	}

	revision.ServeHTTP(w, r)
}

func (h *publishedHandler) refresh() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	next, err := ReadConfig(h.dir)
	if err != nil {
		return err
	}

	current := h.active.Load().config
	if next.Host == current.Host && next.Port == current.Port && next.TLSMode == current.TLSMode &&
		next.Base != current.Base {
		h.active.Store(&handlerRevision{config: next, Handler: Handler(next.Base, h.transport)})
	}

	return nil
}

func belongsToSite(base, path string) bool {
	return path == base || path == base+"/" ||
		strings.HasPrefix(path, base+"/api/") || strings.HasPrefix(path, base+"/static/") ||
		strings.HasPrefix(path, "/s/")
}
