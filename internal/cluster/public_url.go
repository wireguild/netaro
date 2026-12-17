package cluster

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var errPublicURL = errors.New("NETARO_PUBLIC_URL must be an HTTPS origin with a DNS name or IP address and optional port")

// ParsePublicURL returns an origin without a trailing slash. Empty restores the installation default.
func ParsePublicURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme != schemeHTTPS || u.User != nil || u.Host == "" || strings.ContainsAny(raw, "?#%") || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return "", errPublicURL
	}

	name := strings.ToLower(u.Hostname())
	if ip, e := netip.ParseAddr(name); e == nil {
		if ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return "", errPublicURL
		}

		name = ip.String()
		if ip.Is6() {
			name = "[" + name + "]"
		}
	} else if strings.HasPrefix(u.Host, "[") || !validDNSName(name) {
		return "", errPublicURL
	}

	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return "", errPublicURL
		}

		if n != 443 {
			name += ":" + strconv.FormatUint(n, 10)
		}
	}

	return "https://" + name, nil
}

// SetPublicURL updates the public address of the shared panel.
func (m *Master) SetPublicURL(raw string) error {
	origin, err := ParsePublicURL(raw)
	if err == nil {
		m.installURL = origin
	}

	return err
}

func (m *Master) invitationPreview(w http.ResponseWriter, r *http.Request) {
	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	origin := m.publicOrigin(c, r)
	writeJSON(w, http.StatusOK, data.Object{"origin": origin, "warning": invitationWarning(origin)})
}

func (m *Master) publicOrigin(c control, r *http.Request) string {
	if origin := data.Or(c.PublicURL, m.installURL); origin != "" {
		return origin
	}

	scheme := schemeHTTPS
	host := (&url.URL{Host: r.Host}).Hostname()

	ip, _ := netip.ParseAddr(host)
	if r.TLS == nil && (strings.EqualFold(host, "localhost") || ip.IsLoopback()) {
		scheme = schemeHTTP
	}

	return (&url.URL{Scheme: scheme, Host: r.Host}).String()
}

func (m *Master) getPublicURL(w http.ResponseWriter, r *http.Request) {
	c, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"publicURL": m.publicOrigin(c, r), "publicOverride": c.PublicURL})
}

func (m *Master) setPublicURL(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		URL *string `json:"url"`
	}](w, r)
	if !ok {
		return
	}

	if body.URL == nil {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", keyURL, nil)
		return
	}

	origin, err := ParsePublicURL(*body.URL)
	if err != nil {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", keyURL, nil)
		return
	}

	var effective string

	err = m.changeControl(r.Context(), func(c *control) error {
		c.PublicURL = origin
		effective = m.publicOrigin(*c, r)

		return nil
	})
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{keyURL: effective})
}

func invitationWarning(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != schemeHTTPS {
		return schemeHTTP
	}

	host := strings.ToLower(u.Hostname())
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap()

	switch {
	case ip.IsLoopback(), host == "localhost", strings.HasSuffix(host, ".localhost"):
		return "loopback"
	case ip.IsPrivate(), ip.IsLinkLocalUnicast(), netip.MustParsePrefix("100.64.0.0/10").Contains(ip):
		return "private"
	}

	return ""
}

func validDNSName(host string) bool {
	if len(host) > ascii.MaxDomainNameBytes || !strings.Contains(host, ".") {
		return false
	}

	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	// Avoid numeric addresses interpreted differently by browsers and net/url.
	last := host[strings.LastIndexByte(host, '.')+1:]

	return last[0] >= 'a' && last[0] <= 'z' && !strings.HasPrefix(last, "0x")
}
