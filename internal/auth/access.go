package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

// AccessDocument identifies the browser access policy during panel upgrades.
const AccessDocument = "panel-access.json"

// AccessPolicy is local to the service authenticating browsers. Node RPCs and
// certificate enrollment never share the browser's network policy.
type AccessPolicy struct {
	Revision                                              string
	Allowed, VPN                                          []string
	Minutes                                               int
	LoginFailures, APIFailures, WindowSeconds, BanSeconds int
	RequireTOTP, Confirm                                  bool
	VPNOnly                                               bool
}

type strike struct {
	First int64
	Count int
	Until int64
}

type accessState struct {
	sync.Mutex
	config   AccessPolicy
	failures map[string]strike
	grants   map[string]time.Time
}

// Access returns the current browser access policy.
func (a *Service) Access() AccessPolicy {
	a.access.Lock()
	policy := a.access.config
	a.access.Unlock()

	return policy
}

// SessionDuration returns the lifetime to use for new administrator sessions.
func (a *Service) SessionDuration() time.Duration {
	if minutes := a.Access().Minutes; minutes > 0 {
		return time.Duration(minutes) * time.Minute
	}

	return SessionTTL
}

// SetAccess validates and saves the browser access policy if its revision is current.
func (a *Service) SetAccess(c AccessPolicy, remote string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !c.valid() || !c.permits(RemoteIP(remote)) {
		return ErrUnauthorized
	}

	status, err := a.Status()
	if err != nil {
		return err
	}

	if c.RequireTOTP && !status.TOTPEnabled {
		return ErrCodeRequired
	}

	a.access.Lock()
	defer a.access.Unlock()

	if a.access.config.Revision != c.Revision {
		return ErrUnauthorized
	}

	c.Revision = data.Token(12)
	if err := (store.Runtime{DB: a.db, Dir: a.dir}).WriteJSON(AccessDocument, c); err != nil {
		return err
	}

	a.access.config = c
	clear(a.access.failures)
	clear(a.access.grants)
	a.Audit(SecurityEvent{Kind: "access_changed", IP: remote})

	return nil
}

// PermitBrowser applies only to the actual transport address.
func (a *Service) PermitBrowser(remote string) bool {
	ip := RemoteIP(remote)

	a.access.Lock()
	allowed := a.access.config.permits(ip) && a.access.failures[ip].Until <= time.Now().Unix()
	a.access.Unlock()

	return allowed
}

// FailedBrowser records a failed login or API request against the applicable per-address
// limit.
func (a *Service) FailedBrowser(remote string, login bool) {
	ip := RemoteIP(remote)
	if ip == "" {
		return
	}

	a.access.Lock()
	defer a.access.Unlock()

	c := a.access.config

	limit := c.APIFailures
	if login {
		limit = c.LoginFailures
	}

	if limit == 0 {
		return
	}

	now := time.Now().Unix()

	key := "api/" + ip
	if login {
		key = "login/" + ip
	}

	const maxFailureEntries = 4096

	state := a.access.failures[key]
	if state.First+int64(c.WindowSeconds) <= now {
		state = strike{First: now}
	}

	if len(a.access.failures) >= maxFailureEntries && state.Count == 0 {
		for k, v := range a.access.failures {
			if v.Until <= now && v.First+int64(c.WindowSeconds) <= now {
				delete(a.access.failures, k)
			}
		}

		if len(a.access.failures) >= maxFailureEntries {
			return
		}
	}

	state.Count++
	if state.Count < limit {
		a.access.failures[key] = state
		return
	}

	delete(a.access.failures, key)

	until := now + int64(c.BanSeconds)
	a.access.failures[ip] = strike{Until: until}
	a.Audit(SecurityEvent{Kind: "panel_ban", IP: ip, Until: until})
}

// Reconfirm issues a single short-lived permission bound to the session,
// request target and payload digest. No administrator password goes to a node.
func (a *Service) Reconfirm(ctx context.Context, session, remote, password, scope string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.Authorized(session) || len(scope) != 2*sha256.Size {
		return ErrUnauthorized
	}

	if err := a.checkLimits(ctx, remote, false); err != nil {
		return err
	}

	record, err := a.read(passwordFile)
	if err != nil {
		return err
	}

	ok, err := a.checkPassword(ctx, password, record)
	if err != nil {
		return err
	}

	if !ok {
		return a.failAuth(ctx, remote, false, ErrWrongPassword)
	}

	a.access.Lock()
	defer a.access.Unlock()

	now := time.Now()
	for k, expiry := range a.access.grants {
		if !expiry.After(now) {
			delete(a.access.grants, k)
		}
	}

	const maxPendingApprovals = 256

	if len(a.access.grants) >= maxPendingApprovals {
		return ErrUnauthorized
	}

	a.access.grants[sessionDigest(session)+scope] = now.Add(time.Minute)

	return nil
}

// ConsumeApproval removes the approval for the session and scope and reports whether it was
// still valid.
func (a *Service) ConsumeApproval(session, scope string) bool {
	a.access.Lock()
	key := sessionDigest(session) + scope
	expiry := a.access.grants[key]
	delete(a.access.grants, key)
	a.access.Unlock()

	return expiry.After(time.Now())
}

// RemoteIP returns the normalized IP address from an IP or host-port string. It returns an
// empty string for invalid input.
func RemoteIP(remote string) string {
	addr, _, err := net.SplitHostPort(remote)
	if err != nil {
		addr = remote
	}

	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}

	return ip.Unmap().WithZone("").String()
}

func (a *Service) initAccess() error {
	c := AccessPolicy{Minutes: int(SessionTTL / time.Minute), WindowSeconds: int(10 * time.Minute / time.Second), BanSeconds: int(15 * time.Minute / time.Second), Revision: "initial"}

	err := (store.Runtime{DB: a.db, Dir: a.dir}).ReadJSON(AccessDocument, &c)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	a.access.config = c
	a.access.failures = map[string]strike{}
	a.access.grants = map[string]time.Time{}

	return nil
}

func (c AccessPolicy) valid() bool {
	const (
		minSessionMinutes  = 5
		maxSessionMinutes  = 4 * 60
		maxLoginFailures   = 100
		maxAPIFailures     = 500
		minDurationSeconds = 30
		maxDurationSeconds = 24 * 60 * 60
		maxAccessNetworks  = 256
	)

	if c.Minutes < minSessionMinutes || c.Minutes > maxSessionMinutes ||
		c.LoginFailures < 0 || c.LoginFailures > maxLoginFailures ||
		c.APIFailures < 0 || c.APIFailures > maxAPIFailures ||
		c.WindowSeconds < minDurationSeconds || c.WindowSeconds > maxDurationSeconds ||
		c.BanSeconds < minDurationSeconds || c.BanSeconds > maxDurationSeconds ||
		len(c.Allowed)+len(c.VPN) > maxAccessNetworks {
		return false
	}

	for _, list := range [][]string{c.Allowed, c.VPN} {
		for _, s := range list {
			prefix, err := networkPrefix(s)
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
				return false
			}
		}
	}

	return true
}

func (c AccessPolicy) permits(ip string) bool {
	allowed := c.Allowed
	if c.VPNOnly {
		allowed = c.VPN
	}

	if len(allowed) == 0 {
		return !c.VPNOnly
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}

	for _, s := range allowed {
		if prefix, e := networkPrefix(s); e == nil && prefix.Contains(addr) {
			return true
		}
	}

	return false
}

func networkPrefix(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}

	return netip.ParsePrefix(s)
}
