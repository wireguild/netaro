package agent

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const dockerForwardRules = "-P FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD"

func TestDockerForwardOwnership(t *testing.T) {
	ports := []string{"nt123456789abc"}
	const in = "-A FORWARD -i nt123456789abc -m comment --comment netaro-ntabcdef123456 -j ACCEPT"
	const out = "-A FORWARD -o nt123456789abc -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment netaro-ntabcdef123456 -j ACCEPT"
	const installed = dockerForwardRules + "\n" + in + "\n" + out
	for _, tc := range []struct {
		name, rules string
		ports, want []string
	}{
		{"install", dockerForwardRules, ports, []string{in, out}},
		{"nonDocker", "-P FORWARD DROP", ports, nil},
		{"permissive", strings.Replace(dockerForwardRules, "DROP", "ACCEPT", 1), ports, nil},
		{"admin drop", installed + "\n-A FORWARD -j DROP", ports, []string{"-D" + in[2:], "-D" + out[2:], in, out}},
		{"Docker restart", in + "\n" + dockerForwardRules + "\n" + out, ports, []string{"-D" + in[2:], in}},
		{"unrelated comment", dockerForwardRules + "\n" + strings.Replace(in, "nt123456789abc", "eth0", 1), nil, nil},
		{"disabled", installed, nil, []string{"-D" + in[2:], "-D" + out[2:]}},
		{"policy changed", strings.Replace(installed, "DROP", "ACCEPT", 1), ports, []string{"-D" + in[2:], "-D" + out[2:]}},
		{"unchanged", installed, ports, nil},
		{"repair", dockerForwardRules + "\n" + out, ports, []string{in}},
		{"duplicate", installed + "\n" + in, ports, []string{"-D" + in[2:]}},
		{"uninstall", installed + "\n" + strings.Replace(in, "ntabcdef123456", "ntdefabcdefabc", 1), nil, []string{"-D" + in[2:], "-D" + out[2:]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := forwardChanges(tc.rules, "ntabcdef123456", tc.ports); !slices.Equal(got, tc.want) {
				t.Fatalf("changes %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDockerForwardRefresh(t *testing.T) {
	var calls []string
	w := router{hostRuntime: &hostRuntime{execute: func(_, tool string, args ...string) (string, error) {
		calls = append(calls, tool+" "+strings.Join(args, " "))
		return dockerForwardRules, nil
	}}}
	now := time.Now()
	for i, offset := range []time.Duration{0, time.Second, rulesRefreshInterval} {
		if err := w.syncForward("ntabcdef123456", []string{"nt123456789abc"}, now.Add(offset)); err != nil {
			t.Fatal(err)
		}
		if len(calls) != []int{6, 6, 12}[i] {
			t.Fatalf("unexpected commands %v", calls)
		}
	}
	if calls[0] != "iptables -w 2 -S FORWARD" || calls[3] != "ip6tables -w 2 -S FORWARD" {
		t.Fatal(calls)
	}
}
