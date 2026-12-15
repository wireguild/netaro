// Package cleanup reports secondary failures when releasing resources.
// Callers must still check writes, commits and closes that determine success.
package cleanup

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
)

// Close captures the current resource when used with defer. Some owners
// also close it explicitly to report write errors or unblock another goroutine.
func Close(c io.Closer) {
	ReportClose(c, c.Close())
}

// ReportClose logs a secondary close failure when the caller closes the resource directly.
func ReportClose(c io.Closer, err error) {
	if err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
		slog.Warn("close resource",
			slog.String("type", fmt.Sprintf("%T", c)),
			slog.Any("error", err),
		)
	}
}

// Remove also accepts temporary files already renamed into place.
func Remove(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("remove temporary file", slog.Any("error", err))
	}
}
