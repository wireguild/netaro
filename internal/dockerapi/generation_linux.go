package dockerapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/wireguild/netaro/internal/cleanup"
)

// Generation identifies the local dockerd process within one kernel boot.
func Generation(ctx context.Context, socket, hostRoot string) (string, error) {
	if socket == "" {
		socket = DefaultSocket
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return "", err
	}
	defer cleanup.Close(conn)

	socketConn, ok := conn.(*net.UnixConn)
	if !ok {
		return "", fmt.Errorf("unexpected Docker connection type %T", conn)
	}

	raw, err := socketConn.SyscallConn()
	if err != nil {
		return "", err
	}

	var peer *unix.Ucred

	if err := raw.Control(func(fd uintptr) {
		peer, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return "", err
	}

	if err != nil {
		return "", fmt.Errorf("read Docker socket peer credentials: %w", err)
	}

	pid := strconv.Itoa(int(peer.Pid))
	process := func(pid string) string {
		exe, _ := os.Readlink(filepath.Join("/proc", pid, "exe"))
		return strings.TrimSuffix(filepath.Base(exe), " (deleted)")
	}

	if process(pid) == "systemd" {
		// With fd:// the listener belongs to systemd even when dockerd is
		// running. dockerd keeps its actual PID in the host's default pidfile.
		rawPID, err := os.ReadFile(filepath.Join(hostRoot, "/run/docker.pid"))
		if err != nil {
			return "", err
		}

		pid = strings.TrimSpace(string(rawPID))
		if value, err := strconv.Atoi(pid); err != nil || value <= 1 {
			return "", errors.New("invalid dockerd pidfile")
		}
	}

	if process(pid) != "dockerd" {
		return "", errors.New("cannot identify a local dockerd process from the Docker socket")
	}

	stat, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return "", err
	}
	// Field 2 (comm) can contain spaces and parentheses. Field 22 is the
	// process start time in ticks since boot.
	const startTimeIndex = 22 - 3

	line := string(stat)

	endComm := strings.LastIndex(line, ") ")
	if endComm < 0 {
		return "", fmt.Errorf("invalid process stat for dockerd PID %s", pid)
	}

	fields := strings.Fields(line[endComm+2:])
	if len(fields) <= startTimeIndex {
		return "", fmt.Errorf("invalid process stat for dockerd PID %s", pid)
	}

	return pid + ":" + fields[startTimeIndex], nil
}
