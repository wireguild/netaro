// Package recipes makes the installer build recipes available to the updater.
package recipes

import _ "embed"

//go:embed awg.Dockerfile
var AWG string
