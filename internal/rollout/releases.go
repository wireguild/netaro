package rollout

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/buildinfo"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/settings"
)

const maxReleaseResponseBytes = 4 << 20

type Release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// AllowedRelease applies the selected channel independently of the installed version.
func AllowedRelease(channel, tag string) bool {
	switch channel {
	case settings.Stable:
		return buildinfo.StableRelease(tag)
	case settings.Unstable:
		return buildinfo.ReleaseTag(tag)
	}

	return false
}

// LatestRelease selects the highest published SemVer across GitHub release pages.
func LatestRelease(ctx context.Context, client *http.Client, channel string) (Release, error) {
	if channel != settings.Stable && channel != settings.Unstable {
		return Release{}, domain.ErrInvalid
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var best Release

	for page := 1; ; page++ {
		releases, more, err := readPage(ctx, client, page)
		if err != nil {
			return Release{}, err
		}

		for _, r := range releases {
			if r.Draft || channel == settings.Stable && r.Prerelease || !AllowedRelease(channel, r.Tag) {
				continue
			}

			if best.Tag == "" || buildinfo.NewerRelease(best.Tag, r.Tag) {
				best = r
			}
		}

		if !more {
			break
		}
	}

	if best.Tag == "" {
		return Release{}, domain.ErrInvalid
	}

	return best, nil
}

func readPage(ctx context.Context, client *http.Client, page int) ([]Release, bool, error) {
	endpoint := "https://api.github.com/repos/wireguild/netaro/releases?per_page=100&page=" + strconv.Itoa(page)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, false, domain.ErrInvalid
	}

	releases, err := boundedjson.Decode[[]Release](resp.Body, maxReleaseResponseBytes)
	if err != nil || len(releases) > 100 {
		return nil, false, domain.ErrInvalid
	}

	// Construct the next request locally rather than following an arbitrary URL.
	for _, link := range resp.Header.Values("Link") {
		if strings.Contains(link, `rel="next"`) {
			return releases, true, nil
		}
	}

	return releases, false, nil
}

// GitHubLatest is the repository's designated latest release. It may differ
// from the highest SemVer, and is only used to label versions in the panel.
func GitHubLatest(ctx context.Context, client *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/wireguild/netaro/releases/latest", nil)
	if err != nil {
		return ""
	}

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ""
	}

	r, err := boundedjson.Decode[Release](resp.Body, maxReleaseResponseBytes)
	if err != nil || r.Draft || r.Prerelease || !buildinfo.StableRelease(r.Tag) {
		return ""
	}

	return r.Tag
}
