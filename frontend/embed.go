//go:build !nofrontend

// Package frontend provides the React console built by Vite.
package frontend

import (
	"embed"
	"io/fs"
)

const Enabled = true

// Require the entry point and assets even if a partial build left dist behind.
//
//go:embed dist dist/index.html dist/assets
var bundle embed.FS

// Files exposes only Vite’s output directory.
func Files() fs.FS {
	files, err := fs.Sub(bundle, "dist")
	if err != nil {
		panic(err) // The constant path must be a valid fs.FS path.
	}

	return files
}
