package agent

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

const dockerExec = "exec"

var errDockerOutput = errors.New("incomplete docker exec response")

// dockerRead is only for read-only text commands. Docker can report exit 0
// even when the exec stream closes before stdout arrives. Frame the reply
// inside the container so a legitimately empty list is distinguishable from
// lost output. Shell arguments stay separate and the reply stays in memory.
func dockerRead(parent context.Context, name, tool string, args ...string) (string, error) {
	const frame = `reply=$("$@") || exit $?
export LC_ALL=C
printf '%s:%s:' "${#reply}" "$reply"`

	cmd := append([]string{dockerExec, name, "sh", "-c", frame, "_", tool}, args...)

	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()

	for attempt := range 2 {
		raw, err := runToolContext(ctx, "", "docker", cmd...)
		if err != nil {
			// An expired read says nothing about whether the roster exists.
			if attempt != 0 || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return "", errors.Join(errDockerOutput, err)
			}

			return "", err
		}

		size, body, ok := strings.Cut(raw, ":")

		text, end := strings.CutSuffix(body, ":")
		if ok && end && size == strconv.Itoa(len(text)) {
			return strings.TrimSpace(text), nil
		}
	}

	return "", errDockerOutput
}
