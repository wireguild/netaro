//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package app

import (
	"context"
	"errors"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

type commandInput struct {
	ctx  context.Context
	file *os.File
}

func stdin(ctx context.Context) io.Reader {
	return commandInput{ctx, os.Stdin}
}

// Inherited pipes and terminals need not support SetReadDeadline. Poll before
// each read so a partial command cannot keep the process alive after SIGTERM.
func (in commandInput) Read(p []byte) (int, error) {
	fd := in.file.Fd()
	if fd > math.MaxInt32 {
		return 0, os.ErrClosed
	}

	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}

	for {
		if err := in.ctx.Err(); err != nil {
			return 0, err
		}

		n, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}

		if err != nil {
			return 0, err
		}

		if n > 0 {
			if err := in.ctx.Err(); err != nil {
				return 0, err
			}

			return in.file.Read(p)
		}
	}
}
