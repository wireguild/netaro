// Package buildinfo identifies the Netaro release across runtime modes.
package buildinfo

import (
	"encoding/hex"
	"runtime/debug"
	"strings"

	"golang.org/x/mod/semver"
)

const (
	unknownVersion     = "unknown"
	developmentVersion = "(devel)"
)

//nolint:gochecknoglobals // Set by the Go linker with -X.
var buildVersionOverride string

// Version identifies this build in the CLI, panel and backups.
//
//nolint:gochecknoglobals // Immutable after package initialization.
var Version = buildVersion()

func buildVersion() string {
	if buildVersionOverride != "" {
		return buildVersionOverride
	}

	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Path != "github.com/wireguild/netaro" {
		return unknownVersion
	}

	if info.Main.Version == "" {
		return developmentVersion
	}

	return info.Main.Version
}

// semanticVersion accepts both tag spellings and legacy major.minor releases.
func semanticVersion(value string) string {
	v := value
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}

	if !strings.Contains(v, ".") || !semver.IsValid(v) {
		return ""
	}

	return v
}

// ReleaseLabel returns a bounded version for the activity log, or an empty string.
func ReleaseLabel(value string) string {
	if len(value) <= 64 && semanticVersion(value) != "" {
		return value
	}

	return ""
}

// ReleaseTag accepts bounded release tags without build metadata.
func ReleaseTag(value string) bool {
	v := semanticVersion(value)
	return len(value) <= 64 && v != "" && semver.Build(v) == ""
}

// Prerelease reports whether an installed version is a SemVer prerelease.
func Prerelease(value string) bool {
	return semver.Prerelease(semanticVersion(value)) != ""
}

// StableRelease excludes previews from stable updates.
func StableRelease(value string) bool {
	return ReleaseTag(value) && !strings.Contains(value, "-")
}

// NewerRelease compares release precedence, allowing development builds to
// switch to a release. Unrecognized version strings cannot bypass the check.
func NewerRelease(current, target string) bool {
	next := semanticVersion(target)
	if next == "" {
		return false
	}

	if installed := semanticVersion(current); installed != "" {
		return semver.Compare(installed, next) < 0
	}

	switch current {
	case "devel", developmentVersion, unknownVersion:
		return true
	}

	revision := strings.TrimPrefix(current, "git-")
	if len(revision) == 40 || len(revision) == 64 {
		_, err := hex.DecodeString(revision)
		return err == nil
	}

	return false
}

// Release identifies the running binary in backups and monitoring.
// Development builds fall back to the VCS revision when available.
func Release() string {
	if v := Version; v != developmentVersion && v != unknownVersion {
		return v
	}

	if info, ok := debug.ReadBuildInfo(); ok {
		var revision, modified string

		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				revision = setting.Value
			case "vcs.modified":
				if setting.Value == "true" {
					modified = "+dirty"
				}
			}
		}

		if revision != "" {
			return revision + modified
		}
	}

	return "devel"
}
