package panel

import "runtime/debug"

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
