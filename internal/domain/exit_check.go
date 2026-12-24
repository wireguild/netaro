package domain

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ExitCheckURL normalizes optional probe destinations. They are public
// configuration, so credentials and query parameters are not accepted.
func ExitCheckURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	if len(raw) > 512 || strings.ContainsAny(raw, "?#\\ \r\n\t") {
		return "", ErrInvalid
	}

	if !strings.Contains(raw, "://") {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
			raw = "[" + raw + "]"
		}

		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalid
	}

	if u.Port() != "" {
		port, e := strconv.ParseUint(u.Port(), 10, 16)
		if e != nil || port == 0 {
			return "", ErrInvalid
		}
	}

	host := u.Hostname()
	if ip, e := netip.ParseAddr(host); e == nil {
		if !ValidIP(ip) || !ip.IsGlobalUnicast() {
			return "", ErrInvalid
		}
	} else if !validTLSName(host) || !strings.Contains(host, ".") || strings.Trim(host, "0123456789.") == "" || strings.Contains(u.Host, "[") {
		return "", ErrInvalid
	}

	if len(u.String()) > 512 {
		return "", ErrInvalid
	}

	return u.String(), nil
}

func (v Resource) validExitCheck() bool {
	if v.CheckURL == "" {
		return true
	}

	value, err := ExitCheckURL(v.CheckURL)

	return v.IsExit() && err == nil && value == v.CheckURL
}
