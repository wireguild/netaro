// Package routelist parses, downloads and stores routing lists and subscription feeds.
package routelist

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
)

// KindSubscription identifies a list built from subscription feeds.
const KindSubscription = "subscription"

const (
	formatClash = "clash"
	formatSRS   = "srs"
	formatCIDR  = "cidr"
)

// Feed specifies a remote format, optional category and HTTPS URL.
type Feed struct{ Format, Tag, URL string }

// Subscription combines feeds, local entries and download settings.
type Subscription struct {
	Feeds []Feed
	Extra []string
	Hours int
	Via   string
}

// ParseSubscription parses feed definitions and validates the refresh and route directives.
func ParseSubscription(source string) (Subscription, error) {
	var s Subscription

	for line := range strings.SplitSeq(source, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}

		if len(f) == 1 {
			s.Extra = append(s.Extra, f[0])
			continue
		}

		if len(f) != 2 {
			return s, errFormat
		}

		switch f[0] {
		case "hours":
			if s.Hours != 0 {
				return s, errFormat
			}

			const maxSubscriptionHours = 30 * 24
			if _, err := fmt.Sscanf(f[1], "%d", &s.Hours); err != nil || s.Hours < 1 || s.Hours > maxSubscriptionHours || strconv.Itoa(s.Hours) != f[1] {
				return s, errFormat
			}

			continue
		case "via":
			if s.Via != "" || f[1] != routeid.Direct && !routeid.Valid(f[1]) {
				return s, errFormat
			}

			s.Via = f[1]

			continue
		}

		kind, tag, tagged := strings.Cut(f[0], ":")
		switch kind {
		case tokenGeosite, tokenGeoIP:
			category, attribute, hasAttribute := strings.Cut(tag, "@")
			if category == "" || hasAttribute && (kind == tokenGeoIP || attribute == "") {
				return s, errFormat
			}
		case tokenCloud, formatSRS, formatClash, KindDomains, formatCIDR:
			if tagged {
				return s, errFormat
			}
		default:
			return s, errFormat
		}

		if !ValidListURL(f[1]) || !strings.HasPrefix(f[1], httpsPrefix) {
			return s, errFormat
		}

		s.Feeds = append(s.Feeds, Feed{kind, tag, f[1]})
	}

	if len(s.Feeds) == 0 {
		return s, errFormat
	}

	return s, nil
}

func subscriptionEntries(source string, fetch func(string) (string, error)) ([]string, error) {
	s, err := ParseSubscription(source)
	if err != nil {
		return nil, err
	}

	return s.entries(fetch)
}

func (s Subscription) entries(fetch func(string) (string, error)) ([]string, error) {
	var values []string

	add := func(v string) error {
		value, err := normalizeEntry(v)
		if err != nil {
			return err
		}

		values = append(values, value)

		return nil
	}

	for _, feed := range s.Feeds {
		raw, err := fetch(feed.URL)
		if err != nil {
			return nil, err
		}

		before := len(values)

		err = feed.decode(raw, add)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", feed.Format, feed.Tag, err)
		}

		if len(values) == before {
			return nil, fmt.Errorf("empty %s %s", feed.Format, feed.Tag)
		}
	}

	var exceptions []netip.Prefix

	for _, v := range s.Extra {
		if value, ok := strings.CutPrefix(v, policy.PatternExclude+":"); ok {
			if addr, e := netip.ParseAddr(value); e == nil {
				value = netip.PrefixFrom(addr, addr.BitLen()).String()
			}

			if p, e := netip.ParsePrefix(value); e == nil {
				exceptions = append(exceptions, p.Masked())
				continue
			}
		}

		if err := add(v); err != nil {
			return nil, err
		}
	}

	return effectiveEntries(values, exceptions)
}

func effectiveEntries(values []string, exceptions []netip.Prefix) ([]string, error) {
	slices.Sort(values)
	values = slices.Compact(values)

	if len(exceptions) > 0 {
		exceptions = policy.DisjointPrefixes(exceptions)

		result := make([]string, 0, len(values))
		for _, v := range values {
			if strings.Contains(v, "/") {
				if p, e := netip.ParsePrefix(v); e == nil {
					result = appendAllowed(result, p, exceptions)
					continue
				}
			}

			result = append(result, v)
		}

		if len(result) == 0 {
			return nil, errFormat
		}

		slices.Sort(result)
		values = slices.Compact(result)
	}

	return filterExclusions(values)
}

func filterExclusions(values []string) ([]string, error) {
	// Keep domain exclusions for matching broader rules at runtime, but
	// neither exclusions nor names fully covered by them are destinations.
	var excluded map[string]bool

	for _, v := range values {
		if name, ok := strings.CutPrefix(v, policy.PatternExclude+":"); ok {
			if excluded == nil {
				excluded = make(map[string]bool)
			}

			excluded[name] = true
		}
	}

	if len(excluded) != 0 {
		values = slices.DeleteFunc(values, func(v string) bool {
			kind, word, tagged := strings.Cut(v, ":")
			if tagged && kind != policy.PatternExact && kind != policy.PatternSubdomain {
				return false
			}

			if !tagged {
				word = v
			}

			for word != "" {
				if excluded[word] {
					return true
				}

				_, word, _ = strings.Cut(word, ".")
			}

			return false
		})
		if len(values) == len(excluded) {
			return nil, errFormat
		}
	}
	// An explicitly configured quota counts only effective, unique destinations.
	if limit, _ := strconv.Atoi(os.Getenv("NETARO_FEED_MAX_ENTRIES")); limit > 0 && len(values)-len(excluded) > limit {
		return nil, fmt.Errorf("subscription exceeds %d entries", limit)
	}

	return values, nil
}

func readClash(raw string, add func(string) error) error {
	var doc struct {
		Payload []string `yaml:"payload"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return errFormat
	}

	for _, line := range doc.Payload {
		fields := strings.Split(line, ",")

		v := fields[0]
		switch {
		case len(fields) > 1:
			if len(fields) > 2 && (len(fields) != 3 || fields[2] != "no-resolve") {
				return errFormat
			}

			switch strings.ToUpper(v) {
			case "DOMAIN":
				v = policy.PatternExact + ":" + fields[1]
			case "DOMAIN-SUFFIX":
				v = domainPrefix + fields[1]
			case "DOMAIN-KEYWORD":
				v = policy.PatternKeyword + ":" + fields[1]
			case "DOMAIN-REGEX":
				v = policy.PatternRegexp + ":" + fields[1]
			case "IP-CIDR", "IP-CIDR6":
				v = fields[1]
				if _, e := netip.ParsePrefix(v); e != nil {
					return errFormat
				}
			default:
				return errFormat
			}
		case strings.HasPrefix(v, "+."):
			v = v[2:]
		case strings.HasPrefix(v, "*.") || strings.HasPrefix(v, "."):
			// Keep the suffix visible to domain normalization and exclusions.
			v = policy.PatternSubdomain + ":" + strings.TrimPrefix(strings.TrimPrefix(v, "*"), ".")
		case !strings.Contains(v, "/"):
			v = policy.PatternExact + ":" + v
		}

		if err := add(v); err != nil {
			return err
		}
	}

	return nil
}

// appendAllowed splits a prefix only when it contains an excluded subnet.
// The sorted, disjoint exclusions let each child inspect only its own range.
func appendAllowed(out []string, p netip.Prefix, excluded []netip.Prefix) []string {
	i := sort.Search(len(excluded), func(i int) bool { return !excluded[i].Addr().Less(p.Addr()) })
	if i > 0 && excluded[i-1].Contains(p.Addr()) {
		return out
	}

	if i == len(excluded) || !p.Contains(excluded[i].Addr()) {
		return append(out, p.String())
	}

	if excluded[i].Bits() <= p.Bits() {
		return out
	}

	left := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	right := netip.PrefixFrom(pLast(left).Next(), left.Bits())
	excluded = excluded[i:]
	mid := sort.Search(len(excluded), func(j int) bool { return !excluded[j].Addr().Less(right.Addr()) })
	out = appendAllowed(out, left, excluded[:mid])

	return appendAllowed(out, right, excluded[mid:])
}

func normalizeEntry(v string) (string, error) {
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", errFormat
	}

	kind, word, ok := strings.Cut(v, ":")
	if !ok {
		kind, word = tokenDomain, v
	}

	if p, err := netip.ParsePrefix(v); err == nil {
		if p.Bits() < minDownloadedPrefixBits || p.Addr().Is4In6() {
			return "", errFormat
		}

		v = p.Masked().String()
	} else if ip, err := netip.ParseAddr(v); err == nil && ip.Zone() == "" && !ip.Is4In6() {
		v = netip.PrefixFrom(ip, ip.BitLen()).String()
	} else {
		switch kind {
		case policy.PatternRegexp, policy.PatternKeyword:
			if word == "" {
				return "", errFormat
			}

			if kind == policy.PatternRegexp {
				if _, err := regexp.Compile(word); err != nil {
					return "", errFormat
				}
			} else {
				v = strings.ToLower(v)
			}
		case tokenDomain, policy.PatternExact, policy.PatternExclude, policy.PatternSubdomain:
			if strings.ContainsAny(word, " \t,:/#@") {
				return "", errFormat
			}

			names := ParseDomains(word)
			if len(names) != 1 {
				return "", errFormat
			}

			v = names[0]
			if kind != tokenDomain {
				v = kind + ":" + v
			}
		default:
			return "", errFormat
		}
	}

	return v, nil
}

func (feed Feed) decode(raw string, add func(string) error) error {
	var err error

	switch feed.Format {
	case tokenGeoIP, tokenGeosite:
		err = readGeo(raw, feed.Tag, feed.Format == tokenGeoIP, add)
	case formatClash:
		err = readClash(raw, add)
	case formatSRS:
		err = readSRS(raw, add)
	case tokenCloud:
		return readCloud(raw, add)
	case formatCIDR:
		for _, v := range networkTexts(raw, true) {
			if err = add(v); err != nil {
				break
			}
		}
	case KindDomains:
		for line := range strings.SplitSeq(raw, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "include:") {
				return errors.New("expand include directives before importing")
			}

			if strings.HasPrefix(line, policy.PatternRegexp+":") || strings.HasPrefix(line, policy.PatternKeyword+":") || strings.HasPrefix(line, policy.PatternExact+":") {
				v, _, _ := strings.Cut(line, " @")
				err = add(v)
			} else {
				for _, v := range ParseDomains(line) {
					if err = add(v); err != nil {
						break
					}
				}
			}

			if err != nil {
				break
			}
		}
	}

	return err
}

func readCloud(raw string, add func(string) error) error {
	var doc struct {
		Prefixes []struct{ IPv4Prefix, IPv6Prefix string }
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return errFormat
	}

	for _, prefix := range doc.Prefixes {
		v := prefix.IPv4Prefix
		if v == "" {
			v = prefix.IPv6Prefix
		}

		if _, e := netip.ParsePrefix(v); e != nil {
			return errFormat
		}

		if err := add(v); err != nil {
			return err
		}
	}

	return nil
}
