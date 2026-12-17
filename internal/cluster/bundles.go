package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web"
	"github.com/wireguild/netaro/internal/web/httpserver"
	"github.com/wireguild/netaro/internal/web/ui"
)

func (m *Master) shareProfiles(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Device string `json:"device"`
	}](w, r)
	if !ok {
		return
	}

	id, device := r.PathValue("id"), body.Device
	token := data.Token(32)

	var (
		expires time.Time
		origin  string
	)

	err := m.changeControl(r.Context(), func(c *control) error {
		if d, ok := c.Users[id].Devices[device]; c.Users[id].DeletedAt != 0 || !ok || len(d.Profiles) == 0 {
			return ErrAction
		}

		if c.Bundles == nil {
			c.Bundles = map[string]bundle{}
		}

		now := time.Now()
		for hash, item := range c.Bundles {
			if !item.Expires.After(now) {
				delete(c.Bundles, hash)
			}
		}

		origin = m.publicOrigin(*c, r)
		expires = now.Add(24 * time.Hour)
		c.Bundles[tokenDigest(token)] = bundle{User: id, Device: device, Expires: expires}

		return nil
	})
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, data.Object{keyURL: origin + "/profiles/" + token, "expiresAt": expires})
}

func (m *Master) getBundle(ctx context.Context, token string) (control, Device, error) {
	c, err := readControl(ctx, m.db)
	if err != nil {
		return c, Device{}, err
	}

	b, exists := c.Bundles[tokenDigest(token)]
	if !exists || !b.Expires.After(time.Now()) {
		return c, Device{}, errors.New("link expired")
	}

	device, exists := c.Users[b.User].Devices[b.Device]
	if !exists || c.Users[b.User].DeletedAt != 0 {
		return c, Device{}, errors.New("device not found")
	}

	return c, device, nil
}

// Preserve the plain-text and JSON error contracts for non-browser clients.
func bundleError(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Add("Vary", "Accept")

	if strings.Contains(r.Header.Get("Accept"), httpserver.HTMLMediaType) {
		switch {
		case err == nil:
			ui.RenderProfiles(w, ui.ProfilesView{Status: http.StatusNotFound})
			return
		case errors.Is(err, ErrOffline), errors.Is(err, ErrFenced), errors.Is(err, web.ErrViewBusy):
			ui.RenderProfiles(w, ui.ProfilesView{Status: http.StatusServiceUnavailable})
			return
		}
	}

	if err == nil {
		http.NotFound(w, r)
		return
	}

	clusterError(w, err)
}

func (m *Master) bundlePage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")

	c, device, err := m.getBundle(r.Context(), token)
	if err != nil {
		bundleError(w, r, nil)
		return
	}

	var links []ui.ProfileLink

	for id, profile := range device.Profiles {
		node := c.Nodes[id]
		if !c.permitsNode(id) || profile.Revoked {
			continue
		}

		result, err := profileResult(r.Context(), m.db, c, id, profile.Operation)
		if err != nil {
			bundleError(w, r, err)
			return
		}

		if profilePeer(result) != "" {
			links = append(links, ui.ProfileLink{Name: node.Name, URL: "/profiles/" + token + "/" + id})
		}
	}

	slices.SortFunc(links, func(a, b ui.ProfileLink) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}

		return strings.Compare(a.URL, b.URL)
	})

	expires := c.Bundles[tokenDigest(token)].Expires.UTC()
	ui.RenderProfiles(w, ui.ProfilesView{
		Links:     links,
		Expires:   expires.Format("2006-01-02 15:04 UTC"),
		ExpiresAt: expires.Format(time.RFC3339),
	})
}

func (m *Master) downloadProfile(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	c, device, err := m.getBundle(r.Context(), token)
	id := r.PathValue(keyNode)

	profile, found := device.Profiles[id]
	if err != nil || !found || profile.Revoked || !c.permitsNode(id) {
		bundleError(w, r, nil)
		return
	}

	grant, err := profileResult(r.Context(), m.db, c, id, profile.Operation)
	if err != nil {
		bundleError(w, r, err)
		return
	}

	peer := profilePeer(grant)
	if peer == "" {
		bundleError(w, r, nil)
		return
	}

	if r.URL.Query().Get("status") == "1" {
		m.bundleConnection(w, r, c.Epoch, id, profile.Operation, peer)
		return
	}

	op, err := m.Schedule(r.Context(), id, Action{Method: http.MethodGet, Path: clientsAPIPath + "/" + peer + "/profile", Host: r.Host})
	if err != nil {
		bundleError(w, r, err)
		return
	}
	defer m.releaseLiveRead(id, op)

	result, err := m.waitResult(r.Context(), id, op.ID, defaultResultWindow)
	if err != nil || result == nil {
		bundleError(w, r, ErrOffline)
		return
	}

	var config struct {
		Conf string `json:"conf"`
	}
	if result.Code != http.StatusOK || json.Unmarshal(result.Body, &config) != nil || !strings.HasPrefix(config.Conf, "[Interface]") {
		bundleError(w, r, nil)
		return
	}
	// Authorization may change while the agent is preparing the profile.
	current, device, err := m.getBundle(r.Context(), token)

	latest, found := device.Profiles[id]
	if err != nil || current.Fenced || current.Epoch != c.Epoch || !current.permitsNode(id) ||
		!found || latest.Revoked || latest.Operation != profile.Operation {
		bundleError(w, r, nil)
		return
	}

	name := profileFileName(current.Nodes[id].Name, id)

	w.Header().Set("Content-Type", httpserver.BinaryMediaType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".conf"}))
	_, _ = w.Write([]byte(config.Conf))
}

func profileFileName(nodeName, id string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '-'
	}, nodeName)

	name = strings.Trim(name, "-_")
	if name == "" {
		name = "netaro-" + id[:8]
	}

	if len(name) > 24 {
		name = name[:24]
	}

	return name
}

func (m *Master) bundleConnection(w http.ResponseWriter, r *http.Request, epoch uint64, node, operation, peer string) {
	result, err := m.readFinite(r.Context(), &m.finiteReads, node,
		Action{Method: http.MethodGet, Path: clientsAPIPath + "/" + peer, Host: r.Host})
	if err != nil {
		bundleError(w, r, err)
		return
	}

	var client struct {
		Enabled bool `json:"enabled"`
		Live    struct {
			Handshake float64 `json:"handshake"`
		} `json:"live"`
	}
	if result.Code != http.StatusOK || json.Unmarshal(result.Body, &client) != nil {
		bundleError(w, r, nil)
		return
	}

	current, device, err := m.getBundle(r.Context(), r.PathValue("token"))

	profile, found := device.Profiles[node]
	if err != nil || current.Fenced || current.Epoch != epoch || !current.permitsNode(node) ||
		!found || profile.Revoked || profile.Operation != operation {
		bundleError(w, r, nil)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"enabled": client.Enabled, "handshake": client.Live.Handshake})
}
