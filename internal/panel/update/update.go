// Package update checks for releases and reads installer job status.
package update

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	installjob "github.com/wireguild/netaro/internal/installer/job"
	"github.com/wireguild/netaro/internal/store"
)

// Release source defaults and update state files.
const (
	DefaultBranch = "master"
	Stable        = "stable"
	Unstable      = "unstable"
	CheckFile     = "update-check.json"
	JobFile       = "update.json"
	jobResultFile = "update-job-result"
	LogFile       = "update.log"
)

// Source identifies the repository to check for releases.
type Source struct {
	Repository, Branch, Channel string
}

// Result describes the outcome of a release check.
type Result struct {
	latest, releaseTag string
	err                error
}

// StatusStored returns the saved update status for the current version.
func (source Source) StatusStored(storage store.Runtime, current string) data.Object {
	status, _ := storage.Object(CheckFile)

	configured := ValidRepository(source.Repository)
	if !configured || status["repository"] != source.Repository || status["branch"] != source.Branch || status["channel"] != source.Channel {
		status = data.Object{}
	}

	delete(status, "repository")
	delete(status, "branch")
	status["current"] = current
	status["configured"] = configured
	status["channel"] = source.Channel
	latest := data.String(status["latest"])
	tag := data.String(status["release_tag"])
	delete(status, "release_tag")
	delete(status, "release_url")
	delete(status, "revision")

	if source.Channel == Stable && validReleaseVersion(latest) && (tag == latest || tag == "v"+latest) {
		status["release_url"] = "https://github.com/" + source.Repository + "/releases/tag/" + tag
	}

	if source.Channel == Unstable && validCommit(latest) {
		status["revision"] = latest
	}

	status["available"] = (status["release_url"] != nil || status["revision"] != nil) && available(latest, current)

	return status
}

// Lookup checks the configured repository for a release.
func (source Source) Lookup(ctx context.Context, client *http.Client) Result {
	get := func(address, accept string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}

		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Accept", accept)

		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { cleanup.ReportClose(res.Body, res.Body.Close()) }()

		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("update lookup: HTTP %d", res.StatusCode)
		}

		return io.ReadAll(io.LimitReader(res.Body, limit))
	}

	if source.Channel != Unstable {
		const maxReleaseBytes = 1 << 20

		address := "https://api.github.com/repos/" + source.Repository + "/releases/latest"

		raw, err := get(address, "application/vnd.github+json", maxReleaseBytes+1)
		if err != nil {
			return Result{err: err}
		}

		if len(raw) > maxReleaseBytes {
			return Result{err: errors.New("metadata for the Netaro release exceeds size limit")}
		}

		doc, err := data.Decode(bytes.NewReader(raw))
		if err != nil {
			return Result{err: fmt.Errorf("read Netaro release metadata: %w", err)}
		}

		tag := data.String(doc["tag_name"])

		version := strings.TrimPrefix(tag, "v")
		if !validReleaseVersion(version) || data.Bool(doc["prerelease"]) || data.Bool(doc["draft"]) {
			return Result{err: errors.New("invalid Netaro release version")}
		}

		var archive, checksum, amd64, arm64 bool

		for _, asset := range data.Rows(doc["assets"]) {
			switch data.String(asset["name"]) {
			case "netaro-linux-amd64":
				amd64 = true
			case "netaro-linux-arm64":
				arm64 = true
			case "netaro.tar.gz":
				archive = true
			case "netaro.tar.gz.sha256":
				checksum = true
			}
		}

		if !archive || !checksum || !amd64 || !arm64 {
			return Result{err: errors.New("expected a release archive, SHA-256 checksum and Linux binaries for amd64 and arm64")}
		}

		return Result{latest: version, releaseTag: tag}
	}

	address := "https://api.github.com/repos/" + source.Repository + "/commits/" + url.PathEscape(source.Branch)

	raw, err := get(address, "application/vnd.github.sha", 128)
	if err != nil {
		return Result{err: err}
	}

	latest := strings.TrimSpace(string(raw))
	if !validCommit(latest) {
		return Result{err: errors.New("invalid Netaro branch commit")}
	}

	return Result{latest: latest}
}

// RecordStored stores a completed check and returns the version to announce, if any.
func (source Source) RecordStored(storage store.Runtime, current string, previous data.Object, result Result) string {
	latest, releaseTag, err := result.latest, result.releaseTag, result.err

	check := data.Object{"checked": data.Now(), "latest": previous["latest"], "repository": source.Repository, "branch": source.Branch, "channel": source.Channel}
	if err != nil {
		check["error"] = err.Error()
		if _, tag, ok := strings.Cut(data.String(previous["release_url"]), "/releases/tag/"); ok {
			check["release_tag"] = tag
		}
	} else {
		check["latest"] = latest
		check["release_tag"] = releaseTag
	}

	if err := storage.WriteJSON(CheckFile, check); err == nil &&
		latest != previous["latest"] && available(latest, current) {
		return latest
	}

	return ""
}

// JobStored reads the saved installer job status.
func JobStored(storage store.Runtime, current string) data.Object {
	return jobStored(storage, current, installjob.LogLines)
}

// RecoveryInstallerActiveStored reports whether a recovery installer is active.
func RecoveryInstallerActiveStored(storage store.Runtime, current string) bool {
	// A panel update can take a moment to start its installer and publish its PID.
	job, _ := storage.Object(JobFile)
	started := data.Number(job["started"])

	return started > 0 && data.Now()-started < time.Minute.Seconds() && JobStored(storage, current)["state"] == installjob.Running
}

// ValidRepository reports whether repo has a supported repository name.
func ValidRepository(repo string) bool {
	owner, name, found := strings.Cut(repo, "/")
	return found && owner != "" && name != "" && ascii.All(owner, repoNameByte) && ascii.All(name, repoNameByte)
}

func jobStored(storage store.Runtime, current string, readLog func(string) []string) data.Object {
	const maxDisplayLines = 20

	path := filepath.Join(storage.Dir, LogFile)

	job, _ := storage.Object(JobFile)
	for {
		started, id := data.Number(job["started"]), data.String(job["operationId"])

		result := data.Object{"state": installjob.Idle, "current": current}
		if started > 0 {
			result["from"], result["to"], result["started"], result["exit"] = job["from"], job["to"], job["started"], nil
			if id != "" {
				result["operationId"] = id
			}
		}

		var saved struct {
			Started     float64
			OperationID *string // Older cached results contain only the start time.
			Exit        int
			Log         []string
		}
		if storage.DB != nil && started > 0 && storage.ReadJSON(jobResultFile, &saved) == nil &&
			saved.Started == started && (saved.OperationID == nil || *saved.OperationID == id) {
			result["state"], result["exit"], result["log"] = jobExitState(saved.Exit), saved.Exit, saved.Log
			return result
		}

		log := readLog(path)
		if len(log) != 0 {
			// Starting a new update replaces the log before publishing its job.
			// Retry if the log may have been read across a job change.
			latest, _ := storage.Object(JobFile)
			if data.Number(latest["started"]) != started || data.String(latest["operationId"]) != id {
				job = latest
				continue
			}
		}

		tail := log[max(0, len(log)-maxDisplayLines):]

		result["log"] = tail
		if started == 0 && len(log) == 0 {
			return result
		}

		if code, exited := jobExitCode(log); exited {
			result["state"], result["exit"] = jobExitState(code), code
			if storage.DB != nil && started > 0 {
				saved.Started, saved.OperationID, saved.Exit, saved.Log = started, &id, code, tail
				_ = storage.WriteJSON(jobResultFile, saved)
			}

			return result
		}

		if started == 0 {
			if f, err := os.Stat(path); err == nil {
				started = float64(f.ModTime().Unix())
			}
		}

		result["state"] = installjob.Running
		if data.Now()-started >= installjob.UpdateTimeout.Seconds() {
			result["state"] = installjob.Failed
		}

		return result
	}
}

func jobExitCode(log []string) (int, bool) {
	const exitSearchLines = 5

	for i := len(log) - 1; i >= max(0, len(log)-exitSearchLines); i-- {
		value, ok := strings.CutPrefix(strings.TrimSpace(log[i]), "exit=")
		if ok {
			if code, err := strconv.Atoi(value); err == nil && code >= 0 {
				return code, true
			}
		}
	}

	return 0, false
}

func jobExitState(code int) string {
	if code == 0 {
		return installjob.Done
	}

	return installjob.Failed
}

func validReleaseVersion(version string) bool {
	if !strings.Contains(version, ".") {
		return false
	}

	for part := range strings.SplitSeq(version, ".") {
		if part == "" || !ascii.All(part, ascii.Digit) {
			return false
		}
	}

	return true
}

func validCommit(value string) bool {
	const sha1HexLength, sha256HexLength = 40, 64

	return (len(value) == sha1HexLength || len(value) == sha256HexLength) && ascii.All(value, ascii.LowerHex)
}

func available(latest, current string) bool {
	if validCommit(latest) {
		// Local Go pseudo-versions contain the short revision.
		base, _, _ := strings.Cut(current, "+")
		return latest != current && !strings.HasSuffix(base, "-"+latest[:12])
	}

	if !validReleaseVersion(latest) {
		return false
	}

	current = strings.TrimPrefix(current, "v")
	current, _, _ = strings.Cut(current, "+")

	base, _, prerelease := strings.Cut(current, "-")
	if !validReleaseVersion(base) {
		return true
	}

	order := compareVersions(latest, base)

	return order > 0 || order == 0 && prerelease
}

func compareVersions(a, b string) int {
	// Numeric components have no machine-word size limit. Missing trailing
	// components and components containing only zeros compare equally.
	for a != "" || b != "" {
		x, restA, _ := strings.Cut(a, ".")
		y, restB, _ := strings.Cut(b, ".")
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")

		if len(x) != len(y) {
			return len(x) - len(y)
		}

		if x != y {
			return strings.Compare(x, y)
		}

		a, b = restA, restB
	}

	return 0
}

func repoNameByte(c byte) bool { return ascii.Word(c) || c == '.' || c == '-' }
