package master

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/nodestore"
)

const (
	policyField = "policy"
	accessPath  = "/console/access"
)

type loginPolicy struct {
	Revision      int
	Minutes       int
	LoginFailures int
	APIFailures   int
	WindowSeconds int
	BanSeconds    int
	Allowed       []string
	VPN           []string
	VPNOnly       bool
	RequireTOTP   bool
}
type attempt struct {
	Since int64
	Until int64
	Count int
}

func (n *Master) loginRules(r *http.Request) (loginPolicy, error) {
	p := loginPolicy{Minutes: 240, WindowSeconds: 300, BanSeconds: 600}
	if n.DB == nil {
		return p, nil
	}

	raw, found, err := n.ReadLoginPolicy(r.Context())
	if !found && err == nil {
		return p, nil
	}

	if err == nil {
		err = cbor.Unmarshal(raw, &p)
	}

	return p, err
}

func remoteIP(r *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, _ := netip.ParseAddr(host)

	return ip.Unmap()
}

func inRanges(ip netip.Addr, entries []string) bool {
	if len(entries) > 128 {
		return false
	}

	found := false

	for _, s := range entries {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			addr, e := netip.ParseAddr(s)
			if e != nil {
				return false
			}

			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}

		if prefix.Addr().Is4In6() || prefix.Masked() != prefix {
			return false
		}

		found = found || prefix.Contains(ip)
	}

	return found
}

func (p loginPolicy) permits(ip netip.Addr) bool {
	return (len(p.Allowed) == 0 || inRanges(ip, p.Allowed)) && (!p.VPNOnly || inRanges(ip, p.VPN))
}

func (p loginPolicy) valid(ip netip.Addr) bool {
	const (
		minSessionMinutes, maxSessionMinutes   = 5, 4 * 60
		minIntervalSeconds, maxIntervalSeconds = 30, 24 * 60 * 60
		maxLoginFailures, maxAPIFailures       = 100, 500
	)

	return p.Minutes >= minSessionMinutes && p.Minutes <= maxSessionMinutes &&
		p.WindowSeconds >= minIntervalSeconds && p.WindowSeconds <= maxIntervalSeconds &&
		p.BanSeconds >= minIntervalSeconds && p.BanSeconds <= maxIntervalSeconds &&
		p.LoginFailures >= 0 && p.LoginFailures <= maxLoginFailures &&
		p.APIFailures >= 0 && p.APIFailures <= maxAPIFailures && p.permits(ip)
}

// Called with adminAuth held. Keep additional source-specific limits
// independent of the global password budget and of gateway sync.
func (a *adminAuth) recordFailure(key string, threshold int, p loginPolicy, now int64) bool {
	const maxAttemptKeys = 4096

	if threshold == 0 {
		return false
	}

	if a.attempts == nil {
		a.attempts = map[string]attempt{}
	}

	if len(a.attempts) >= maxAttemptKeys {
		for k, v := range a.attempts {
			if v.Until <= now && now-v.Since >= int64(p.WindowSeconds) {
				delete(a.attempts, k)
			}
		}

		if len(a.attempts) >= maxAttemptKeys && a.attempts[key].Count == 0 {
			return false
		}
	}

	v := a.attempts[key]
	if now-v.Since >= int64(p.WindowSeconds) || v.Until > 0 && v.Until <= now {
		v = attempt{Since: now}
	}

	v.Count++
	if v.Count >= threshold {
		v.Until = now + int64(p.BanSeconds)
	}

	a.attempts[key] = v

	return v.Until > now
}

func (n *Master) accessSettings(w http.ResponseWriter, r *http.Request, p loginPolicy, now int64) {
	ip := remoteIP(r)
	if r.Method == http.MethodGet {
		secret, _, err := n.factor(r)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		locked, failures := 0, 0

		for _, v := range n.auth.attempts {
			if v.Until > now {
				locked++
			}

			if now-v.Since < int64(p.WindowSeconds) {
				failures += v.Count
			}
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(map[string]any{"remote": ip.String(), policyField: p, "totp": secret != nil, "locked": locked, "failures": failures})

		return
	}

	var next loginPolicy
	if r.Method != http.MethodPost || json.Unmarshal([]byte(r.PostForm.Get(policyField)), &next) != nil || next.Revision != p.Revision || !next.valid(ip) {
		http.Error(w, "invalid or stale policy", http.StatusConflict)
		return
	}

	if next.RequireTOTP {
		secret, _, err := n.factor(r)
		if err != nil || secret == nil {
			http.Error(w, "configure TOTP first", http.StatusConflict)
			return
		}

		clear(secret)
	}

	next.Revision++

	raw, err := cbor.Marshal(next)
	if err == nil {
		err = n.applyAdminChange(r, "access", nodestore.LoginPolicy(raw))
	}

	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	n.auth.policyEpoch.Add(1)
	clear(n.auth.attempts)
	w.WriteHeader(http.StatusNoContent)
}
