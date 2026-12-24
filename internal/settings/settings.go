// Package settings defines shared panel and CLI configuration rules.
package settings

import (
	"regexp"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	Stable        = "stable"
	Unstable      = "unstable"
	DefaultBranch = "master"
)

type Preferences struct {
	Revision     int64
	ListHours    int64
	ListVersions int64
	DNSLimit     int64
	RawHours     int64
	ExitHistory  bool
}

type Network struct {
	Resolver string
	TLSName  string
	Channel  string
	Branch   string
	Latest   string
	Hours    int64
	Checked  int64
	Failed   bool
}

var branchName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

func ValidBranch(branch string) bool {
	if len(branch) > 160 || strings.Contains(branch, "..") {
		return false
	}

	for part := range strings.SplitSeq(branch, "/") {
		if !branchName.MatchString(part) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}

	return true
}

func SourceKey(channel, branch string) string {
	if channel == Unstable && branch != "" && branch != DefaultBranch {
		return channel + ":" + branch
	}

	return channel
}

// SplitSourceKey decodes the stored channel and supplies the implicit branch.
// Validation stays with the caller so even invalid settings can be read.
func SplitSourceKey(source string) (channel, branch string) {
	channel, branch, _ = strings.Cut(source, ":")
	if branch == "" {
		branch = DefaultBranch
	}

	return channel, branch
}

func (p Preferences) Validate() error {
	if p.ListVersions < 0 || p.ListHours < 0 || p.DNSLimit < 1 || p.DNSLimit > 100 || p.RawHours < 1 || p.RawHours > 2160 {
		return domain.ErrInvalid
	}

	return nil
}

func (p Network) Validate() error {
	if p.Hours < 0 || p.Hours > 720 || p.Channel != Stable && p.Channel != Unstable || p.Channel == Unstable && p.Branch != "" && !ValidBranch(p.Branch) {
		return domain.ErrInvalid
	}

	return nil
}
