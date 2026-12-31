package master

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/frontend"
	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/syncwire"
)

// Keep the agent-facing API stable. Accounts and download permissions are
// computed from the same database snapshot as the selected resources.
type consoleView struct {
	ExactDeviceExpiry map[string]string `json:",omitempty"`
	ExactExpiry       map[string]string `json:",omitempty"`
	ExactUntil        map[string]string `json:",omitempty"`
	ExactGlobal       map[string]string `json:",omitempty"`
	ExactQuota        map[string]string `json:",omitempty"`
	Now               int64
	MasterVersion     string
	FeatureCatalog    []string
	UsedFeatures      []string
	Summary           consoleSummary
	View
	Accounts        []consoleAccount
	Quotas          map[uuid.UUID]nodestore.AccountQuota `json:",omitempty"`
	SharedDirectory bool                                 `json:",omitempty"`
	Name            string
	Downloads       map[string][]domain.ProfileFormat
	DownloadKinds   map[string]string                 `json:",omitempty"`
	FormatsByKind   map[string][]domain.ProfileFormat `json:",omitempty"`
}

func (n *Master) consoleState(w http.ResponseWriter, r *http.Request) {
	// Older consoles and direct clients still receive full rows for each gateway.
	shared := r.Header.Get("Netaro-Directory") == "shared"

	compact := shared && r.Header.Get("Netaro-Compact") == "1"

	q := &n.consoleFull
	if compact {
		q = &n.compactQueue
	} else if shared {
		q = &n.sharedQueue
	}

	rows, data, err := q.read(r.Context(), func(ctx context.Context) ([]View, error) {
		return n.loadViews(ctx, viewOptions{accounts: true, names: true, shared: shared, compact: compact})
	})
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", jsonType)

	if data != nil {
		_, _ = w.Write(data)
		return
	}

	_ = json.NewEncoder(w).Encode(consoleResponse(rows))
}

type consoleAccount struct {
	User           string
	Name           string
	Device         string
	Disabled       bool
	PanelAccess    bool `json:",omitempty"`
	DeviceDisabled bool
	Expires        int64
	DeviceExpires  int64
	Global         int64
	Quota          int64
	Until          int64
}

func consoleAccounts(rows []accountRow) []consoleAccount {
	if rows == nil {
		return nil
	}
	// Render the UUIDs into one backing string for the JSON response.
	var ids strings.Builder
	ids.Grow(len(rows) * 72)

	var buf [domain.IDTextLen]byte

	appendID := func(id uuid.UUID) string {
		start := ids.Len()
		text, _ := id.AppendText(buf[:0])
		ids.Write(text)

		return ids.String()[start:]
	}

	out := make([]consoleAccount, len(rows))
	for i, r := range rows {
		a := &out[i]
		a.User = appendID(r.User)

		a.PanelAccess = r.PanelAccess

		a.Name = r.Name
		if a.Name == "" {
			a.Name = a.User
		}

		if r.Device != (uuid.UUID{}) {
			a.Device = appendID(r.Device)
		}

		a.Disabled, a.DeviceDisabled = r.Disabled, r.DeviceDisabled
		a.Expires, a.DeviceExpires = r.Expires, r.DeviceExpires
		a.Global, a.Quota, a.Until = r.Global, r.Quota, r.Until
	}

	return out
}

func consoleRows(views []View) []consoleView {
	now := time.Now().Unix()

	result := make([]consoleView, 0, len(views))
	for _, v := range views {
		v.summary.VPNListeners = protection.VPNListeners(v.Items)
		v.summary.ServerIP, v.summary.TunnelIPv4, v.summary.TunnelIPv6 = serverDefaults(v)

		var (
			downloads, formatsByKind map[string][]domain.ProfileFormat
			kinds                    map[string]string
		)

		if v.compact {
			kinds = make(map[string]string)
			formatsByKind = make(map[string][]domain.ProfileFormat)
		} else {
			downloads = make(map[string][]domain.ProfileFormat)
		}

		var (
			ids strings.Builder
			buf [domain.IDTextLen]byte
		)

		for i := range v.Items {
			item := &v.Items[i]
			if item.Kind == domain.KindProfile && v.CanDownload(*item) {
				if formats := v.Formats(*item); len(formats) > 0 {
					if ids.Len() == 0 {
						ids.Grow(domain.IDTextLen * len(v.Items))
					}

					start := ids.Len()
					text, _ := item.ID.AppendText(buf[:0])
					ids.Write(text)
					id := ids.String()[start:]

					if v.compact {
						kind := v.index[item.Instance].Kind
						kinds[id] = kind
						formatsByKind[kind] = formats
					} else {
						downloads[id] = formats
					}
				}
			}
		}

		used := syncwire.UsedFeatures(v.Items, v.Released)
		for i := range v.Items {
			compactPolicyLists(&v.Items[i])
		}

		if v.compact {
			// The client reconstructs states from Report.Status.
			v.compactStates = nil
		}

		row := consoleView{
			DownloadKinds: kinds, FormatsByKind: formatsByKind,
			Quotas: v.quotas, SharedDirectory: v.quotas != nil, Now: now,
			MasterVersion: buildinfo.Version, FeatureCatalog: syncwire.FeatureIDs(), UsedFeatures: used,
			Summary: v.summary, Name: v.name, View: v, Accounts: consoleAccounts(v.Accounts), Downloads: downloads,
		}
		row.preserveLimits()
		result = append(result, row)
	}

	return result
}

// Keep the numeric fields for existing clients. JavaScript needs decimal
// strings for limits and expiry timestamps outside its safe integer range.
func (v *consoleView) preserveLimits() {
	const maxSafe = 1<<53 - 1

	keep := func(dst *map[string]string, id string, value int64) {
		if value <= maxSafe {
			return
		}

		if *dst == nil {
			*dst = map[string]string{}
		}

		(*dst)[id] = strconv.FormatInt(value, 10)
	}

	for _, a := range v.Accounts {
		keep(&v.ExactGlobal, a.User, a.Global)
		keep(&v.ExactQuota, a.User, a.Quota)
		keep(&v.ExactUntil, a.User, a.Until)
		keep(&v.ExactExpiry, a.User, a.Expires)
		keep(&v.ExactDeviceExpiry, a.Device, a.DeviceExpires)
	}

	for id, q := range v.Quotas {
		if q.Quota > maxSafe || q.Until > maxSafe {
			key := id.String()
			keep(&v.ExactQuota, key, q.Quota)
			keep(&v.ExactUntil, key, q.Until)
		}
	}
}

// Only existing public files with Vite fingerprints reach this handler.
// HTML, the favicon and authenticated responses keep their own cache policy.
func serveAsset(w http.ResponseWriter, r *http.Request) {
	files := frontend.Files()
	name := strings.TrimPrefix(r.URL.Path, "/console/")

	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")

	if strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css") {
		w.Header().Add("Vary", "Accept-Encoding")

		if r.Header.Get("Range") == "" && acceptsGzip(r.Header) {
			compressed, err := fs.Sub(files, "gzip")
			if err == nil {
				if _, err := fs.Stat(compressed, name); err == nil {
					files = compressed

					w.Header().Set("Content-Encoding", "gzip")
				}
			}
		}
	}

	http.StripPrefix("/console", http.FileServerFS(files)).ServeHTTP(w, r)
}

// Use the plain gzip token sent by browsers. Keep weighted preferences
// and range requests on the original representation.
func acceptsGzip(header http.Header) bool {
	for _, line := range header.Values("Accept-Encoding") {
		for token := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "gzip") {
				return true
			}
		}
	}

	return false
}

// Only the login shell and bundled static assets are public.
func (n *Master) serveConsole(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}

	switch {
	case r.URL.Path == "/console/metrics" || r.URL.Path == "/console/traffic" || r.URL.Path == "/console/events" || r.URL.Path == "/console/system":
		data, err := n.monitor(r)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return true
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(data)
	case r.URL.Path == "/console/certificate":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="master.pem"`)
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: n.Cert})
	case r.URL.Path == "/console/trace":
		n.trace(w, r)
	case r.URL.Path == "/console/state":
		n.consoleState(w, r)
	case r.URL.Path == "/" || r.URL.Path == loginPath:
		index, err := fs.ReadFile(frontend.Files(), "index.html")
		if err != nil {
			http.Error(w, "console bundle unavailable", http.StatusServiceUnavailable)
			return true
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")

		if n.panelBase != "" {
			index = bytes.Replace(index, []byte(`name="netaro-admin-prefix" content=""`), []byte(`name="netaro-admin-prefix" content="`+n.panelBase+`"`), 1)
		}

		_, _ = w.Write(index)
	case strings.HasPrefix(r.URL.Path, "/console/assets/") || r.URL.Path == "/console/netaro.png":
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return true
		}

		http.StripPrefix("/console", http.FileServerFS(frontend.Files())).ServeHTTP(w, r)
	default:
		return false
	}

	return true
}

type consoleSummary struct {
	LocalPanelPort int                      `json:",omitempty"`
	VPNListeners   []protection.VPNListener `json:",omitempty"`
	ServerIP       string                   `json:",omitempty"`
	TunnelIPv6     string                   `json:",omitempty"`
	TunnelIPv4     string                   `json:",omitempty"`
	Firewall       *protection.State
	MonthBytes     *int64
	Host           *hostPoint
}

func readSummary(tx *sql.Tx, v *View) error {
	summary, err := nodestore.ReadSummary(tx, v.ID)
	if err != nil {
		return err
	}

	v.summary.MonthBytes = summary.MonthBytes
	if summary.Firewall != nil {
		if err = cbor.Unmarshal(summary.Firewall, &v.summary.Firewall); err != nil {
			return err
		}
	}

	if len(summary.Host) > 0 {
		return cbor.Unmarshal(summary.Host, &v.summary.Host)
	}

	return nil
}

type consoleGateway struct {
	*consoleView
	Items []domain.WireResource
}

func consoleResponse(rows []consoleView) []consoleGateway {
	result := make([]consoleGateway, len(rows))
	for i := range rows {
		out := &result[i]
		out.consoleView = &rows[i]

		out.Items = domain.WireItems(rows[i].Items, out.compact)
	}

	return result
}
