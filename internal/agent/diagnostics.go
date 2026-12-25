package agent

import (
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/syncwire"
)

// Collect only network state, without VPN configuration or key material.
func (w *gateway) networkReport(id uuid.UUID) *syncwire.Diagnostics {
	result := &syncwire.Diagnostics{}
	read := func(program string, args ...string) string {
		text, err := w.local("", program, args...)
		if err != nil {
			result.Error += program + " " + strings.Join(args, " ") + ": unavailable\n"
			return ""
		}

		if len(text) > 1<<20 {
			result.Error += program + ": truncated\n"
			text = text[:1<<20]
		}

		return text
	}

	result.Ruleset = read("nft", "list", "table", "inet", iface(id))
	for _, family := range []string{"-4", "-6"} {
		result.Rules += read("ip", family, "rule", "show") + "\n"
		result.Routes += read("ip", family, "route", "show", "table", "all") + "\n"
	}

	return result
}

func (n *Agent) networkJob(j *syncwire.Job, host engine) string {
	w, ok := host.(*gateway)

	s, _, err := n.Target()
	if !ok || err != nil || j.Target != s.ID || s.Revision != j.Generation || string(j.Input) != j.Kind {
		return syncwire.JobStale
	}

	if j.Kind == syncwire.ActionJournal {
		archive, e := journalArchive()
		if e != nil {
			return syncwire.JobFailed
		}

		j.Output = &syncwire.Diagnostics{Journal: archive}

		return syncwire.JobDone
	}

	if j.Kind == syncwire.ActionDiagnostics {
		j.Output = w.networkReport(s.ID)
		return syncwire.JobDone
	}

	w.rulesHash = ""
	w.mapped = nil

	report, err := n.reconcile(host)
	if err != nil || !report.FullyApplied() || report.Revision != j.Generation {
		return syncwire.JobFailed
	}

	return syncwire.JobDone
}
