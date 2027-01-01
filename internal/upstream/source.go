// Package upstream resolves stable vendor assets without accepting arbitrary URLs.
package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

type asset struct {
	Name   string
	Digest string
}
type release struct {
	Tag    string `json:"tag_name"`
	Assets []asset
}
type tag struct {
	Name   string
	Commit struct{ SHA string }
}

var errMetadata = errors.New("missing or invalid engine release metadata")

func fetch(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "curl", "-q", "--proto", "=https", "-fsSL", "--max-filesize", "4194304", "--max-time", "20", "--retry", "1", "https://api.github.com/repos/"+path) // #nosec G204 G702 -- only fixed repository paths reach this function.

	reader, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}

	if err = cmd.Start(); err != nil {
		return err
	}

	const maxReleaseBytes = 4 << 20

	data, err := io.ReadAll(io.LimitReader(reader, maxReleaseBytes+1))
	_ = reader.Close()

	if e := cmd.Wait(); e != nil {
		// Wait reports a killed subprocess as ExitError even on cancellation.
		return fmt.Errorf("%s: %w", path, errors.Join(ctx.Err(), e))
	}

	if err != nil || len(data) > maxReleaseBytes {
		return errMetadata
	}

	return json.Unmarshal(data, out)
}

func stableTag(tag string) bool {
	return tag != "" && semver.Canonical(tag) == tag && semver.Prerelease(tag) == ""
}

func binary(r release, engine, arch string) (string, error) {
	if !stableTag(r.Tag) || (arch != "amd64" && arch != "arm64") {
		return "", errMetadata
	}

	version := strings.TrimPrefix(r.Tag, "v")

	var repo, name string

	switch engine {
	case "xray":
		repo = "XTLS/Xray-core"

		name = "Xray-linux-64.zip"
		if arch == "arm64" {
			name = "Xray-linux-arm64-v8a.zip"
		}
	case "egress":
		repo = "SagerNet/sing-box"
		name = "sing-box-" + version + "-linux-" + arch + "-musl.tar.gz"
	default:
		return "", errMetadata
	}

	for _, a := range r.Assets {
		if a.Name == name && regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(a.Digest) {
			return fmt.Sprintf("%s %s https://github.com/%s/releases/download/%s/%s", version, a.Digest[7:], repo, r.Tag, name), nil
		}
	}

	return "", errMetadata
}

func latestTag(ctx context.Context, repo string) (string, error) {
	var tags []tag
	if err := fetch(ctx, "amnezia-vpn/"+repo+"/tags?per_page=100", &tags); err != nil {
		return "", err
	}

	// A maintenance tag can precede a newer stable series in the response.
	validSHA := regexp.MustCompile(`^[a-f0-9]{40}$`)

	var best tag
	for _, t := range tags {
		if stableTag(t.Name) && semver.Compare(t.Name, best.Name) > 0 && validSHA.MatchString(t.Commit.SHA) {
			best = t
		}
	}

	if best.Name == "" {
		return "", errMetadata
	}

	return best.Name + " " + best.Commit.SHA, nil
}

// Resolve returns only validated versions, commits and SHA-256 asset URLs.
func Resolve(ctx context.Context, engine, arch string) (string, error) {
	if engine == "awg" {
		daemon, err := latestTag(ctx, "amneziawg-go")
		if err != nil {
			return "", err
		}

		tools, err := latestTag(ctx, "amneziawg-tools")
		if err != nil {
			return "", err
		}

		return daemon + " " + tools, nil
	}

	repo, ok := map[string]string{"xray": "XTLS/Xray-core", "egress": "SagerNet/sing-box"}[engine]
	if !ok {
		return "", errMetadata
	}

	var r release
	if err := fetch(ctx, repo+"/releases/latest", &r); err != nil {
		return "", err
	}

	return binary(r, engine, arch)
}
