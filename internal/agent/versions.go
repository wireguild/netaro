package agent

import (
	"context"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/domain"
)

func moduleVersion(name string) string {
	data, err := os.ReadFile("/sys/module/" + name + "/version")
	if err != nil || len(data) > 128 {
		return ""
	}

	return strings.TrimSpace(string(data))
}

func engineVersion(ctx context.Context, key, id string) string {
	// Source labels preserve release tags when a daemon reports a legacy version.
	label, err := runToolContext(ctx, "", "docker", "image", "inspect", "--format", `{{index .Config.Labels "netaro.version"}}`, id)
	if err == nil && label != "" && label != "<no value>" && len(label) <= 160 {
		return label
	}

	var command string

	switch key {
	case domain.AwgImage:
		command = "amneziawg-go --version | head -1; awg --version"
	case domain.ProxyImage:
		command = "xray version | head -1"
	case domain.PkiImage:
		command = "openvpn --version | head -1; ipsec --version | head -1"
	case domain.ExitImage:
		command = "sing-box version | head -1"
	default:
		return ""
	}

	output, err := runToolContext(ctx, "", "docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--entrypoint", "/bin/sh", id, "-c", command)
	if err != nil {
		return ""
	}

	return versionSummary(output)
}

func versionSummary(output string) string {
	var parts []string

	for line := range strings.SplitSeq(output, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}

		switch f[0] {
		case "Linux":
			if len(f) > 2 && f[1] == "strongSwan" {
				v, _, _ := strings.Cut(f[2], "/")
				parts = append(parts, "strongSwan "+strings.TrimPrefix(v, "U"))
			}
		case "sing-box":
			if len(f) > 2 {
				parts = append(parts, "sing-box "+f[2])
			}
		case "Xray", "OpenVPN", "amneziawg-go", "amneziawg-tools":
			parts = append(parts, f[0]+" "+f[1])
		}
	}

	result := strings.Join(parts, " · ")
	if len(result) > 192 {
		return ""
	}

	return result
}

// A slow Docker daemon must not delay the gateway heartbeat.
func (s *syncSender) probeVersions(ctx context.Context, probe func(context.Context, string, string) string) {
	if s.pendingVersions != nil {
		return
	}

	missing := map[string]string{}

	for _, c := range s.caps {
		if imageID.MatchString(c.Build) && s.versions[c.Build] == "" {
			missing[c.Build] = domain.Protocols[c.Engine].ImageVar
		}
	}

	if len(missing) == 0 {
		return
	}

	result := make(chan map[string]string, 1)
	s.pendingVersions = result

	go func() {
		versions := map[string]string{}

		for id, key := range missing {
			if ctx.Err() != nil {
				break
			}

			versions[id] = probe(ctx, key, id)
		}

		result <- versions
	}()
}

func (s *syncSender) applyVersions() {
	select {
	case result := <-s.pendingVersions:
		s.pendingVersions = nil
		current := map[string]string{}

		for _, c := range s.caps {
			if v := result[c.Build]; v != "" {
				current[c.Build] = v
			} else if v = s.versions[c.Build]; v != "" {
				current[c.Build] = v
			}
		}

		s.versions = current
	default:
	}

	for i, c := range s.caps {
		s.caps[i].Version = s.versions[c.Build]
	}
}
