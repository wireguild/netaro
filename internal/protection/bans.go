package protection

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// MaxBans bounds the number of automatic bans applied by the panel.
const MaxBans = 256

const maxBanDurationSeconds = 7 * 24 * 60 * 60

// Only consume sshd journal records, retaining neither usernames nor messages.
var failure = regexp.MustCompile("^Failed (?:password|publickey|keyboard-interactive/pam) for .* from ([0-9a-fA-F.:]+) port [0-9]+(?: |$)")

// Lookback returns the SSH log lookback window in seconds.
func (p Policy) Lookback() int {
	if p.Escalate {
		return p.Window + maxBanDurationSeconds
	}

	return p.Window + p.Duration
}

// Failures derives active SSH bans from recent failed logins and manual releases.
func Failures(log string, p Policy, now int64, cleared map[string]int64) []Ban {
	cutoffs := map[netip.Addr]int64{}

	trusted := p.trustedNetworks()
	strikes := map[netip.Addr]int{}
	hits := map[netip.Addr][]int64{}

	var result []Ban

	for line := range strings.SplitSeq(log, "\n") {
		stamp, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}

		sec, _, _ := strings.Cut(stamp, ".")

		ts, err := strconv.ParseInt(sec, 10, 64)
		if err != nil || ts > now || ts < now-int64(p.Lookback()) {
			continue
		}

		_, msg, ok := strings.Cut(rest, "]: ")
		if !ok {
			continue
		}

		match := failure.FindStringSubmatch(msg)
		if match == nil {
			continue
		}

		ip, err := netip.ParseAddr(match[1])

		ip = ip.Unmap()
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() || trusted.contains(ip) {
			continue
		}

		cutoff, banned := cutoffs[ip]
		if !banned && len(cleared) > 0 {
			cutoff = cleared[ip.String()]
		}

		if ts <= cutoff {
			continue
		}

		list := hits[ip]

		list = append(list, ts)
		for len(list) > 0 && ts-list[0] > int64(p.Window) {
			list = list[1:]
		}

		if len(list) >= p.Threshold {
			duration := p.Duration
			if p.Escalate {
				duration = min(maxBanDurationSeconds, duration<<min(4, strikes[ip]))
				strikes[ip]++
			}

			until := ts + int64(duration)
			if until > now {
				result = append(result, Ban{ip, until})
				if len(result) >= MaxBans {
					break
				}
			}

			list = nil
			// The cutoff is inclusive, but the ban expires at until.
			cutoffs[ip] = until - 1
		}

		hits[ip] = list
	}

	return result
}
