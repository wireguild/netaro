package agent

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Docker can set FORWARD's policy to DROP. An accept in our earlier
// nftables transit chain cannot override a later base chain. Append after
// Docker and administrator rules so their explicit drops still win.
func (w *router) syncForward(table string, ports []string, now time.Time) error {
	key := strings.Join(ports, ",")
	if key == w.forwardPorts && now.Before(w.forwardCheck) {
		return nil
	}
	// A partial update must invalidate the previous cache even if the configuration reverts.
	w.forwardCheck = time.Time{}
	for _, tool := range []string{"iptables", "ip6tables"} {
		rules, err := w.local("", tool, "-w", "2", "-S", "FORWARD")
		if errors.Is(err, exec.ErrNotFound) {
			continue
		}

		if err != nil {
			return err
		}

		for _, change := range forwardChanges(rules, table, ports) {
			args := append([]string{"-w", "2"}, strings.Fields(change)...)
			if _, err = w.local("", tool, args...); err != nil {
				return fmt.Errorf("sync Docker forwarding: %w", err)
			}
		}
	}

	w.forwardPorts = key
	w.forwardCheck = now.Add(rulesRefreshInterval)

	return nil
}

// Only recognize the two forms we emit. A comment alone is not ownership.
var managedForward = regexp.MustCompile(`^-A FORWARD (-i nt[0-9a-f]{12}|-o nt[0-9a-f]{12} -m conntrack --ctstate RELATED,ESTABLISHED) -m comment --comment netaro-nt[0-9a-f]{12} -j ACCEPT$`)

func forwardChanges(rules, table string, ports []string) []string {
	lines := strings.Split(rules, "\n")
	suffix := " -m comment --comment netaro-" + table + " -j ACCEPT"

	var want, changes []string

	if slices.Contains(lines, "-P FORWARD DROP") && slices.Contains(lines, "-A FORWARD -j DOCKER-USER") {
		for _, name := range ports {
			want = append(want, "-A FORWARD -i "+name+suffix, "-A FORWARD -o "+name+" -m conntrack --ctstate RELATED,ESTABLISHED"+suffix)
		}
	}
	// A Docker restart or a new administrator rule may leave our accepts
	// above a deny. Keep all gateways in one tail block to avoid reordering
	// each other's rules on every refresh.
	lastForeign := -1

	for i, line := range lines {
		if strings.HasPrefix(line, "-A FORWARD ") && !managedForward.MatchString(line) {
			lastForeign = i
		}
	}

	for pos, line := range lines {
		if !strings.HasSuffix(line, suffix) || !managedForward.MatchString(line) {
			continue
		}

		if i := slices.Index(want, line); pos > lastForeign && i >= 0 {
			want = slices.Delete(want, i, i+1)
		} else {
			changes = append(changes, "-D"+line[2:])
		}
	}

	return append(changes, want...)
}
