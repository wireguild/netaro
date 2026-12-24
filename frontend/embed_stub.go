//go:build nofrontend

// Package frontend provides an empty console when built with the nofrontend tag.
package frontend

import (
	"embed"
	"io/fs"
)

const Enabled = false

// Files returns an empty filesystem when the panel is disabled.
func Files() fs.FS { return embed.FS{} }
