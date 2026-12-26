// Package settings defines shared panel and CLI configuration rules.
package settings

import (
	"strings"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/domain"
)

const (
	Stable   = "stable"
	Unstable = "unstable"
)

const maxRawHours = 90 * 24

type Preferences struct {
	Revision     int64
	ListHours    int64
	ListVersions int64
	DNSLimit     int64
	RawHours     int64
	ExitHistory  bool
}

type Network struct {
	Transport       string
	Fallback        string
	FallbackTLSName string
	Resolver        string
	TLSName         string
	Channel         string
	Branch          string
	Latest          string
	GitHubLatest    string
	Hours           int64
	Checked         int64
	Prerelease      bool
	Failed          bool
}

func branchByte(c byte) bool {
	return ascii.Word(c) || c == '.' || c == '-'
}

func ValidBranch(branch string) bool {
	if len(branch) > 160 || strings.Contains(branch, "..") {
		return false
	}

	for part := range strings.SplitSeq(branch, "/") {
		if part == "" || !ascii.Word(part[0]) || !ascii.All(part[1:], branchByte) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}

	return true
}

func SourceKey(channel, branch string) string {
	if channel == Unstable && branch != "" {
		return channel + ":" + branch
	}

	return channel
}

// SplitSourceKey decodes the stored channel with an optional source branch.
// Validation stays with the caller so even invalid settings can be read.
func SplitSourceKey(source string) (channel, branch string) {
	channel, branch, _ = strings.Cut(source, ":")

	return channel, branch
}

func (p Preferences) Validate() error {
	if p.ListVersions < 0 || p.ListHours < 0 || p.DNSLimit < 1 || p.DNSLimit > domain.MaxDNSHistory || p.RawHours < 1 || p.RawHours > maxRawHours {
		return domain.ErrInvalid
	}

	return nil
}

func (p Network) Validate() error {
	const maxRefreshHours = 30 * 24

	if p.Hours < 0 || p.Hours > maxRefreshHours || p.Channel != Stable && p.Channel != Unstable || p.Channel == Unstable && p.Branch != "" && !ValidBranch(p.Branch) {
		return domain.ErrInvalid
	}

	return nil
}
