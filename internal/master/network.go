package master

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	// GitHub allows 1,000 assets per release. Budget 3 KiB per asset
	// (about twice the REST example) plus 1 MiB for notes and other fields.
	// https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
	maxReleaseResponseBytes = 4 << 20
)

func parseNetwork(r *http.Request) (settings.Network, error) {
	f := r.PostForm.Get
	p := settings.Network{Resolver: strings.TrimSpace(f("resolver")), TLSName: strings.TrimSpace(f("tls_name")), Channel: f("channel"), Branch: strings.TrimSpace(f("branch"))}

	hours, err := strconv.ParseInt(f("update_hours"), 10, 64)
	if err != nil || !validPanelResolver(p.Resolver, p.TLSName) {
		return settings.Network{}, domain.ErrInvalid
	}

	p.Hours = hours

	return p, nil
}

func validPanelResolver(resolver, name string) bool {
	if resolver == "" {
		return name == ""
	}

	ip, err := netip.ParseAddr(resolver)

	return err == nil && listTarget(ip) && (name == "" || validHost(name))
}

func (n *Master) panelResolver(ctx context.Context) (*net.Resolver, error) {
	p, err := nodestore.ReadNetwork(ctx, n.DB)
	if err != nil {
		return nil, err
	}

	if !validPanelResolver(p.Resolver, p.TLSName) {
		return nil, domain.ErrInvalid
	}

	if p.Resolver == "" {
		return net.DefaultResolver, nil
	}

	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 3 * time.Second}
		if p.TLSName == "" {
			return d.DialContext(ctx, network, net.JoinHostPort(p.Resolver, "53"))
		}

		config := syncwire.HTTPSConfig()
		config.ServerName = p.TLSName

		return (&tls.Dialer{NetDialer: d, Config: config}).DialContext(ctx, "tcp", net.JoinHostPort(p.Resolver, "853"))
	}}, nil
}

func (n *Master) panelTransport() *http.Transport {
	return &http.Transport{TLSClientConfig: syncwire.HTTPSConfig(), DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		resolver, e := n.panelResolver(ctx)
		if e != nil {
			return nil, e
		}

		return (&net.Dialer{Timeout: 6 * time.Second, Resolver: resolver}).DialContext(ctx, network, address)
	}}
}

func latestRelease(ctx context.Context, client *http.Client, channel string) (string, error) {
	channel, branch := settings.SplitSourceKey(channel)
	endpoint := "https://api.github.com/repos/wireguild/netaro/releases/latest"

	if channel == settings.Unstable {
		if !settings.ValidBranch(branch) {
			return "", domain.ErrInvalid
		}

		endpoint = "https://api.github.com/repos/wireguild/netaro/commits/" + url.PathEscape(branch)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}

	if channel == settings.Unstable {
		// Request only the object ID, without file patches or commit metadata.
		// https://docs.github.com/en/rest/commits/commits#get-a-commit
		req.Header.Set("Accept", "application/vnd.github.sha")
	}

	// A canceled HTTP request can leave its dial running for reuse.
	defer client.CloseIdleConnections()

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	type releaseInfo struct {
		Tag string `json:"tag_name"`
	}

	if resp.StatusCode != http.StatusOK {
		return "", domain.ErrInvalid
	}

	if channel == settings.Unstable {
		const maxSHABytes = 40 + 2 // Hex SHA-1 and optional CRLF.

		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSHABytes+1))
		if err != nil || len(raw) > maxSHABytes {
			return "", domain.ErrInvalid
		}

		sha := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\r\n"), "\n")
		if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(sha) {
			return "", domain.ErrInvalid
		}

		return sha, nil
	}

	result, err := boundedjson.Decode[releaseInfo](resp.Body, maxReleaseResponseBytes)
	if err != nil {
		return "", domain.ErrInvalid
	}

	if channel == settings.Stable && buildinfo.StableRelease(result.Tag) {
		return result.Tag, nil
	}

	return "", domain.ErrInvalid
}

func (n *Master) checkRelease(ctx context.Context, manual bool) error {
	if !n.releaseCheck.TryLock() {
		return domain.ErrInvalid
	}
	defer n.releaseCheck.Unlock()

	p, err := nodestore.ReadNetwork(ctx, n.DB)
	if err != nil || !manual && (p.Hours == 0 || p.Checked+p.Hours*3600 > time.Now().Unix()) {
		return err
	}

	source := settings.SourceKey(p.Channel, p.Branch)
	latest, checkErr := latestRelease(ctx, &http.Client{Transport: n.panelTransport(), Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, source)
	err = nodestore.SaveCheck(ctx, n.DB, p, latest, checkErr != nil)

	return errors.Join(err, checkErr)
}

func (n *Master) pollReleases(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		if membudget.Current().Level < membudget.Defer {
			_ = n.checkRelease(ctx, false)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
