package rollout

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/buildinfo"
)

const maxBinary = 256 << 20

// ReleaseClient restricts redirects for both peers. The control plane never
// supplies a host, redirect, command line or installation path.
func ReleaseClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 4 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errStage
		}

		switch req.URL.Host {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		}

		return errStage
	}}
}

func asset(ctx context.Context, c *http.Client, tag, name string) (io.ReadCloser, error) {
	if !buildinfo.ReleaseTag(tag) {
		return nil, errStage
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/wireguild/netaro/releases/download/"+tag+"/"+name, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxBinary {
		resp.Body.Close()
		return nil, errStage
	}

	return resp.Body, nil
}

// Keep cancellation observable even when the response headers arrived successfully.
func bodyError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return errors.Join(fallback, ctx.Err())
	}

	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, cause) {
			return errors.Join(fallback, cause)
		}
	}

	return fallback
}

func Manifest(ctx context.Context, c *http.Client, tag string) (map[string]string, error) {
	body, err := asset(ctx, c, tag, "netaro-binaries.sha256")
	if err != nil {
		return nil, err
	}
	defer body.Close()

	const maxManifestBytes = 1024

	raw, err := io.ReadAll(io.LimitReader(body, maxManifestBytes+1))
	if err != nil || len(raw) > maxManifestBytes {
		return nil, bodyError(ctx, err, errStage)
	}

	hashes := map[string]string{}

	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !Valid(fields[0]) {
			return nil, errStage
		}

		arch, ok := strings.CutPrefix(fields[1], "netaro-linux-")
		if !ok || (arch != "arm64" && arch != "amd64") || hashes[arch] != "" {
			return nil, errStage
		}

		hashes[arch] = fields[0]
	}

	if len(hashes) != 2 {
		return nil, errStage
	}

	return hashes, nil
}

func Download(ctx context.Context, c *http.Client, tag, arch, digest, path string) error {
	hashes, err := Manifest(ctx, c, tag)
	if err != nil {
		return err
	}

	if !Valid(digest) || hashes[arch] != digest {
		return errStage
	}

	body, err := asset(ctx, c, tag, "netaro-linux-"+arch)
	if err != nil {
		return err
	}
	defer body.Close()

	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}

	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(f, hash), io.LimitReader(body, maxBinary+1))

	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || size == 0 || size > maxBinary || hex.EncodeToString(hash.Sum(nil)) != digest {
		_ = os.Remove(path)
		return bodyError(ctx, copyErr, errStage)
	}

	return nil
}

// CanUpgrade enforces forward progress after the master selects the channel.
func CanUpgrade(current, tag string) bool {
	return buildinfo.ReleaseTag(tag) && buildinfo.NewerRelease(current, tag)
}
