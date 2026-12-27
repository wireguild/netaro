package master

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

type profileRequest struct {
	syncwire.Ticket
	Answer chan string
}

type exportSource struct {
	kind     string
	instance int
	policy   int
	enabled  bool
}

func (n *Master) ExportProfile(gateway, id uuid.UUID) (domain.Resource, exportSource, error) {
	return n.exportProfile(context.Background(), gateway, id)
}

func (n *Master) exportProfile(ctx context.Context, gateway, id uuid.UUID) (domain.Resource, exportSource, error) {
	var v, server, policy domain.Resource

	record, err := n.ExportableProfile(ctx, id, gateway, time.Now().Unix())
	raw, serverRaw, policyRaw := record.Profile, record.Server, record.Policy

	if err != nil || nodestore.DecodeResource(raw, &v) != nil || nodestore.DecodeResource(serverRaw, &server) != nil || nodestore.DecodeResource(policyRaw, &policy) != nil || !v.CurrentProfile(time.Now().Unix()) {
		return v, exportSource{}, domain.ErrInvalid
	}

	enabled := v.Enabled(map[uuid.UUID]domain.Resource{server.ID: server, policy.ID: policy})

	return v, exportSource{server.Kind, server.Generation, policy.Generation, enabled}, nil
}

type share struct {
	uid     string
	gateway uuid.UUID
	profile domain.Resource
	until   time.Time
}

func (n *Master) Share(gateway uuid.UUID, v domain.Resource, until time.Time) string {
	return n.issueShare("", gateway, v, until)
}

func (n *Master) issueShare(uid string, gateway uuid.UUID, v domain.Resource, until time.Time) string {
	token := rand.Text()

	n.links.Range(func(k, x any) bool {
		if current, ok := x.(share); !ok || !time.Now().Before(current.until) {
			n.links.Delete(k)
		}

		return true
	})
	n.links.Store(string(domain.Digest([]byte(token))), share{uid, gateway, v, until})

	return "/once/" + token
}

func (n *Master) once(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")

	if r.Method == http.MethodGet {
		fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><form method="post"><button>Скачать один раз</button></form>`)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method", http.StatusMethodNotAllowed)

		return
	}

	val, ok := n.links.LoadAndDelete(string(domain.Digest([]byte(strings.TrimPrefix(r.URL.Path, "/once/")))))
	if !ok {
		http.Error(w, "expired", http.StatusGone)
		return
	}

	x, ok := val.(share)
	if !ok {
		http.Error(w, "invalid link", http.StatusGone)
		return
	}

	r.PostForm = url.Values{"gateway": {x.gateway.String()}, "id": {x.profile.ID.String()}}
	n.serveProfile(w, r, &x)
}

func (n *Master) Download(w http.ResponseWriter, r *http.Request) { n.serveProfile(w, r, nil) }

func (n *Master) validShare(ctx context.Context, x *share, v domain.Resource) bool {
	if x == nil {
		return true
	}

	return time.Now().Before(x.until) && reflect.DeepEqual(v, x.profile) && (x.uid == "" || n.telegramOwner(ctx, x.uid) == v.Owner)
}

func (n *Master) serveProfile(w http.ResponseWriter, r *http.Request, x *share) {
	id, g := domain.LookupID(r.PostFormValue("id")), domain.LookupID(r.PostFormValue("gateway"))

	v, source, e := n.exportProfile(r.Context(), g, id)
	if e != nil || !source.enabled || !n.validShare(r.Context(), x, v) {
		http.Error(w, "unavailable", http.StatusForbidden)
		return
	}

	format := r.PostFormValue("format")
	descriptor, ok := domain.Protocols[source.kind].Format(format)

	if !ok {
		http.Error(w, "unknown format", http.StatusBadRequest)
		return
	}

	// Both AmneziaVPN exports wrap the existing agent file, including on older gateways.
	native := format == domain.FormatVPN || format == domain.FormatVPNQR
	if native {
		format = domain.FormatFile
	}

	req := &profileRequest{Format: format, Nonce: rand.Text(), ID: id, Generation: v.Generation, Answer: make(chan string, 1)}
	if _, ok := n.requests.LoadOrStore(g, req); ok {
		http.Error(w, "busy", http.StatusConflict)
		return
	}

	defer n.requests.Delete(g)

	select {
	case <-r.Context().Done():
		return
	case <-time.After(12 * time.Second):
		http.Error(w, "offline", http.StatusGatewayTimeout)
	case file := <-req.Answer:
		current, currentSource, e := n.exportProfile(r.Context(), g, id)
		if e != nil || currentSource != source || !reflect.DeepEqual(current, v) || file == "" || !n.validShare(r.Context(), x, current) {
			http.Error(w, "unavailable", http.StatusForbidden)
			return
		}

		if native {
			file, e = amneziaProfile(source.kind, file, descriptor.ID)
			if e != nil {
				http.Error(w, "invalid tunnel profile", http.StatusBadGateway)
				return
			}
		}

		writeProfile(descriptor, w, id.String(), file)
	}
}

func (n *Master) Pending(h syncwire.Hello) *syncwire.Ticket {
	value, ok := n.requests.Load(h.ID)
	if !ok {
		return nil
	}

	req, ok := value.(*profileRequest)
	if !ok {
		return nil
	}

	if h.Transfer != nil && h.Transfer.Nonce == req.Nonce {
		// Older agents can render the file before their final status check.
		var file string
		if req.Ready(h.Report) {
			file = h.Transfer.File
		}

		select {
		case req.Answer <- file:
		default:
		}

		return nil
	}

	return &req.Ticket
}
