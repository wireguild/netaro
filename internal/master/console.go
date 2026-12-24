package master

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	ExactGlobal    map[string]string `json:",omitempty"`
	ExactQuota     map[string]string `json:",omitempty"`
	Now            int64
	MasterVersion  string
	FeatureCatalog []string
	UsedFeatures   []string
	Summary        consoleSummary
	View
	Accounts        []accountRow
	Quotas          map[string]nodestore.AccountQuota `json:",omitempty"`
	SharedDirectory bool                              `json:",omitempty"`
	Name            string
	Downloads       map[string][]domain.ProfileFormat
}

func (n *Master) consoleState(w http.ResponseWriter, r *http.Request) {
	// Older consoles and direct clients still receive full rows for each gateway.
	shared := r.Header.Get("Netaro-Directory") == "shared"

	views, err := n.loadViews(r.Context(), viewOptions{accounts: true, names: true, shared: shared})
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	now := time.Now().Unix()

	result := make([]consoleView, 0, len(views))
	for _, v := range views {
		v.summary.VPNListeners = protection.VPNListeners(v.Items)
		v.summary.ServerIP, v.summary.TunnelIPv4, v.summary.TunnelIPv6 = serverDefaults(v)
		downloads := make(map[string][]domain.ProfileFormat)

		for _, item := range v.Items {
			if item.Kind == domain.KindProfile && v.CanDownload(item) {
				if formats := v.Formats(item); len(formats) > 0 {
					downloads[item.ID] = formats
				}
			}
		}

		used := syncwire.UsedFeatures(v.Items, v.Released)
		for i := range v.Items {
			compactPolicyLists(&v.Items[i])
		}

		row := consoleView{
			Quotas: v.quotas, SharedDirectory: v.quotas != nil, Now: now,
			MasterVersion: buildinfo.Version, FeatureCatalog: syncwire.FeatureIDs(), UsedFeatures: used,
			Summary: v.summary, Name: v.name, View: v, Accounts: v.Accounts, Downloads: downloads,
		}
		row.preserveLimits()
		result = append(result, row)
	}

	w.Header().Set("Content-Type", jsonType)
	_ = json.NewEncoder(w).Encode(result)
}

// Keep the numeric fields for existing clients. JavaScript needs decimal
// strings for byte counts outside its safe integer range.
func (v *consoleView) preserveLimits() {
	const maxSafe = 1<<53 - 1
	for _, a := range v.Accounts {
		if a.Global > maxSafe {
			if v.ExactGlobal == nil {
				v.ExactGlobal = map[string]string{}
			}

			v.ExactGlobal[a.User] = strconv.FormatInt(a.Global, 10)
		}

		if a.Quota > maxSafe {
			if v.ExactQuota == nil {
				v.ExactQuota = map[string]string{}
			}

			v.ExactQuota[a.User] = strconv.FormatInt(a.Quota, 10)
		}
	}

	for id, q := range v.Quotas {
		if q.Quota > maxSafe {
			if v.ExactQuota == nil {
				v.ExactQuota = map[string]string{}
			}

			v.ExactQuota[id] = strconv.FormatInt(q.Quota, 10)
		}
	}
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
	VPNListeners []protection.VPNListener `json:",omitempty"`
	ServerIP     string                   `json:",omitempty"`
	TunnelIPv6   string                   `json:",omitempty"`
	TunnelIPv4   string                   `json:",omitempty"`
	Firewall     *protection.State
	MonthBytes   *int64
	Host         *hostPoint
}

func readSummary(tx *sql.Tx, v *View) error {
	summary, err := nodestore.ReadSummary(tx, v.ID)
	if err != nil {
		return err
	}

	v.summary.MonthBytes = summary.MonthBytes
	if summary.Firewall != nil {
		if err = json.Unmarshal(summary.Firewall, &v.summary.Firewall); err != nil {
			return err
		}
	}

	if len(summary.Host) > 0 {
		return json.Unmarshal(summary.Host, &v.summary.Host)
	}

	return nil
}
