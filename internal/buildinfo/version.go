// Package buildinfo identifies the Netaro release across runtime modes.
package buildinfo

import (
	"regexp"
	"runtime/debug"
	"strings"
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
		return "unknown"
	}

	if info.Main.Version == "" {
		return "(devel)"
	}

	return info.Main.Version
}

var versionPattern = regexp.MustCompile(`^v?[0-9]+([.][0-9]+){1,4}([-+][A-Za-z0-9.-]+)?$`)

// ReleaseLabel returns a bounded version for the activity log, or an empty string.
func ReleaseLabel(value string) string {
	if len(value) <= 64 && versionPattern.MatchString(value) {
		return value
	}

	return ""
}

// StableRelease accepts only numeric release labels without a build or prerelease suffix.
func StableRelease(value string) bool {
	return ReleaseLabel(value) != "" && !strings.ContainsAny(value, "-+")
}

// Release identifies the running binary in backups and monitoring.
// Development builds fall back to the VCS revision when available.
func Release() string {
	if v := Version; v != "(devel)" && v != "unknown" {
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
