package master

import (
	"context"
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

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/rollout"
	"github.com/wireguild/netaro/internal/settings"
	"github.com/wireguild/netaro/internal/syncwire"
)

func parseNetwork(r *http.Request) (settings.Network, error) {
	f := r.PostForm.Get
	p := settings.Network{
		Resolver:        strings.TrimSpace(f("resolver")),
		TLSName:         strings.TrimSpace(f("tls_name")),
		Transport:       f("dns_transport"),
		Fallback:        strings.TrimSpace(f("fallback")),
		FallbackTLSName: strings.TrimSpace(f("fallback_tls_name")),
		Channel:         f("channel"),
		Branch:          strings.TrimSpace(f("branch")),
	}

	hours, err := strconv.ParseInt(f("update_hours"), 10, 64)
	if err != nil || !normalizePanelDNS(&p) {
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

	if !normalizePanelDNS(&p) {
		return nil, domain.ErrInvalid
	}

	if p.Resolver == "" {
		return net.DefaultResolver, nil
	}

	return newPanelResolver(p, (&net.Dialer{}).DialContext, syncwire.HTTPSConfig()), nil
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

func latestRelease(ctx context.Context, client *http.Client, source string) (rollout.Release, error) {
	// A canceled HTTP request can leave its dial running for reuse.
	defer client.CloseIdleConnections()

	channel, branch := settings.SplitSourceKey(source)
	if channel == settings.Unstable && branch != "" {
		if !settings.ValidBranch(branch) {
			return rollout.Release{}, domain.ErrInvalid
		}

		sha, err := latestCommit(ctx, client, branch)

		return rollout.Release{Tag: sha}, err
	}

	return rollout.LatestRelease(ctx, client, channel)
}

func latestCommit(ctx context.Context, client *http.Client, branch string) (string, error) {
	endpoint := "https://api.github.com/repos/wireguild/netaro/commits/" + url.PathEscape(branch)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("Accept", "application/vnd.github.sha")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", domain.ErrInvalid
	}

	const maxSHABytes = 64 + 2 // Hex SHA-256 and optional CRLF.

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSHABytes+1))
	if err != nil || len(raw) > maxSHABytes {
		return "", rollout.InvalidReleaseResponse(ctx, err)
	}

	sha, crlf := strings.CutSuffix(string(raw), "\r\n")
	if !crlf {
		sha = strings.TrimSuffix(sha, "\n")
	}

	if !regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`).MatchString(sha) {
		return "", domain.ErrInvalid
	}

	return sha, nil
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
	client := &http.Client{Transport: n.panelTransport(), Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	release, checkErr := latestRelease(ctx, client, source)

	p.Latest, p.Prerelease, p.GitHubLatest = release.Tag, release.Prerelease, ""
	if checkErr == nil && p.Branch == "" {
		p.GitHubLatest = rollout.GitHubLatest(ctx, client)
		client.CloseIdleConnections()
	}

	err = nodestore.SaveCheck(ctx, n.DB, p, checkErr != nil)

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
