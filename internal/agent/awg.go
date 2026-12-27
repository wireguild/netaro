package agent

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const unsetAWGKey = "(none)"

var imageID = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

func (w *hostRuntime) container(id uuid.UUID) string {
	return "netaro-" + iface(w.n.Link.ID) + "-" + iface(id)
}

func (w *wgEngine) control(id uuid.UUID, args ...string) (string, error) {
	family, err := w.n.localFamily(id)
	if err != nil {
		return "", err
	}

	switch family {
	case domain.FamilyAWG:
		kernel, err := w.n.KernelAWG(id)
		if err != nil {
			return "", err
		}

		if kernel {
			return w.local("", domain.FamilyAWG, args...)
		}

		if len(args) > 0 && args[0] == "show" {
			return dockerRead(context.Background(), w.container(id), domain.FamilyAWG, args...)
		}

		return runTool("", "docker", append([]string{dockerExec, w.container(id), domain.FamilyAWG}, args...)...)
	case "wg":
		return w.local("", "wg", args...)
	default:
		return "", domain.ErrInvalid
	}
}

func (w *wgEngine) verifyAWGPort(v domain.LinkSpec) error {
	if domain.Protocols[v.Kind].Family != domain.FamilyAWG {
		return nil
	}

	dev, want := iface(v.ID), strconv.Itoa(v.SocketPort())

	port, err := w.control(v.ID, "show", dev, "listen-port")
	if err != nil || port == want {
		return err
	}

	if _, err = w.control(v.ID, "set", dev, "listen-port", want); err != nil {
		return err
	}

	port, err = w.control(v.ID, "show", dev, "listen-port")
	if err == nil && port != want {
		return errBusyPort
	}

	return err
}

func (w *wgEngine) params(v domain.LinkSpec) (string, error) {
	if v.ImportedAWG {
		p, e := w.n.linkProfile(v)
		if e != nil || v.AWGOptions == "" {
			return p.Parameters, e
		}

		return mergeAWG(p.Parameters, v.AWGOptions, true)
	}

	header := ""

	if v.Kind != domain.KindAWG15 && v.Kind != domain.KindAWG20 {
		key, e := w.key(scopedKey(v.ID, "header"), max(1, v.HeaderVersion), true)
		if e != nil {
			return "", e
		}

		header = base64.StdEncoding.EncodeToString(key.Bytes())
	}

	return mergeAWG(awgParams(v, header), v.AWGOptions, false)
}

func awgParams(v domain.LinkSpec, headerKey string) string {
	count, minimum, maximum := v.Jc, v.Jmin, v.Jmax
	if count == 0 {
		count, minimum, maximum = 5, 10, 50
	}

	h := v.HeaderValues()
	if headerKey == "" {
		params := fmt.Sprintf("Jc = %d\nJmin = %d\nJmax = %d\n", count, minimum, maximum) + fmt.Sprintf("S1 = %s\nS2 = %s\nH1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\n", h[0], h[1], h[4], h[5], h[6], h[7])
		if v.Kind == domain.KindAWG20 {
			params += fmt.Sprintf("S3 = %s\nS4 = %s\n", h[2], h[3])
		}

		return params
	}

	params := map[string]string{
		"Jc": strconv.Itoa(count), "Jmin": strconv.Itoa(minimum), "Jmax": strconv.Itoa(maximum),
		"S1": h[0], "S2": h[1], "S3": h[2], "S4": h[3], "H1": h[4], "H2": h[5], "H3": h[6], "H4": h[7],
		"HeaderProtectionKey": headerKey, "ContentPaddingAddition": "10-100", "RekeyAfterTime": "100-120",
		"RekeyTimeout": "3-7", "RejectAfterTime": "150-180", "KeepaliveTimeout": "5-15",
		"MaxHandshakeAttempts": "15-20", "RandomTrailers": "on", "DisableCookies": "on",
	}

	var lines []string
	for k, v := range params {
		lines = append(lines, k+" = "+v+"\n")
	}

	sort.Strings(lines)

	return strings.Join(lines, "")
}

func (w *hostRuntime) stopContainer(id uuid.UUID) error {
	return w.removeContainer(id, false)
}

func (w *hostRuntime) removeContainer(id uuid.UUID, replacing bool) error {
	name := w.container(id)

	actual, e := runTool("", "docker", "ps", "-aq", "--no-trunc", "--filter", "name=^/"+name+"$", "--filter", "label=netaro.owner="+w.n.Link.ID.String()+":"+id.String())
	if e != nil || actual == "" {
		return e
	}

	var previous error
	if replacing {
		previous = w.containerFailure(id, nil)
	}

	_, e = runTool("", "docker", "rm", "-f", actual)

	return errors.Join(previous, e)
}

// The TUN link can appear before amneziawg-go opens its control socket.
// Probe the fresh container with a read-only command. Retrying setconf could
// repeat a partially applied write or mask an invalid configuration.
func waitAWGControl(name, dev string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	for {
		pk, err := dockerRead(ctx, name, domain.FamilyAWG, "show", dev, "public-key")
		if err == nil {
			if pk != unsetAWGKey && pk != "" {
				return domain.ErrInvalid
			}

			return nil
		}

		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (w *wgEngine) startAWG(v domain.LinkSpec, key *ecdh.PrivateKey, exists bool) (err error) {
	if v.KernelAWG {
		return w.startKernelAWG(v, key, exists)
	}

	image := protocolImage(domain.Protocols[v.Kind])
	if !imageID.MatchString(image) {
		return errors.New("AWG image ID required")
	}

	name := w.container(v.ID)
	dev := iface(v.ID)

	label := w.n.Link.ID.String() + ":" + v.ID.String()
	if exists {
		if _, err := w.process(v); err != nil {
			return err
		}

		// A crash can leave an owned TUN and running process before setconf.
		pk, e := dockerRead(context.Background(), name, domain.FamilyAWG, "show", dev, "public-key")
		if e != nil {
			return e
		}

		if pk == public(key) {
			return nil
		}
		// Only repair an uninitialized interface. Never overwrite another key.
		if pk != unsetAWGKey && pk != "" {
			return domain.ErrInvalid
		}

		return w.configureAWG(v, key)
	}

	if e := w.removeContainer(v.ID, true); e != nil {
		return e
	}

	_, e := runTool("", "docker", "run", "-d", "--pull=never", "--name", name, "--label", "netaro.owner="+label, "--network", engineNetwork(), "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--no-healthcheck", "--entrypoint", "amneziawg-go", image, "-f", dev)
	if e != nil {
		return e
	}

	defer func() {
		if err != nil {
			err = w.containerFailure(v.ID, err)
			_ = w.stopContainer(v.ID)
		}
	}()

	// A successful control read requires the TUN to exist. Use the same
	// readiness deadline for both instead of polling with alias writes.
	if e = waitAWGControl(name, dev); e != nil {
		return fmt.Errorf("wait for AWG control: %w", e)
	}

	if _, e = w.local("", "ip", "link", "set", dev, "alias", "netaro:"+label); e != nil {
		return fmt.Errorf("set AWG interface alias: %w", e)
	}

	if e = w.configureAWG(v, key); e != nil {
		return fmt.Errorf("configure AWG interface: %w", e)
	}

	return nil
}

func (w *wgEngine) configureAWG(v domain.LinkSpec, key *ecdh.PrivateKey) error {
	dev := iface(v.ID)

	params, e := w.params(v)
	if e != nil {
		return e
	}

	input := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n%s", base64.StdEncoding.EncodeToString(key.Bytes()), v.SocketPort(), params)
	if v.KernelAWG {
		_, e = w.local(input, domain.FamilyAWG, "setconf", dev, "/dev/stdin")
	} else {
		_, e = runTool(input, "docker", "exec", "-i", w.container(v.ID), domain.FamilyAWG, "setconf", dev, "/dev/stdin")
	}

	return e
}

func (w *wgEngine) startKernelAWG(v domain.LinkSpec, key *ecdh.PrivateKey, exists bool) (err error) {
	if !(domain.Resource{Kind: v.Kind}).SupportsKernelAWG() {
		return domain.ErrInvalid
	}

	dev := iface(v.ID)
	if exists {
		pk, e := w.local("", domain.FamilyAWG, "show", dev, "public-key")
		if e != nil {
			return e
		}

		if pk == unsetAWGKey || pk == "" {
			return w.configureAWG(v, key)
		}

		if pk != public(key) {
			return domain.ErrInvalid
		}

		return nil
	}

	if _, err = w.local("", "ip", "link", "add", dev, "type", "amneziawg"); err != nil {
		return err
	}

	defer func() {
		if err != nil {
			_, _ = w.local("", "ip", "link", "del", dev)
		}
	}()

	if _, err = w.local("", "ip", "link", "set", dev, "alias", "netaro:"+w.n.Link.ID.String()+":"+v.ID.String()); err != nil {
		return err
	}

	return w.configureAWG(v, key)
}

// Parse only the normalized lines returned by ParseExitProfile or awgParams.
func awgFields(params string) (map[string]string, string) {
	fields := map[string]string{}

	var header string

	for line := range strings.SplitSeq(params, "\n") {
		name, value, ok := strings.Cut(line, " = ")
		if !ok {
			continue
		}

		if strings.EqualFold(name, "HeaderProtectionKey") {
			header = value
			continue
		}

		for _, key := range domain.AWGFields() {
			if strings.EqualFold(name, key) {
				fields[key] = value
				break
			}
		}
	}

	return fields, header
}

func publicAWGProfile(params string) (string, bool) {
	fields, header := awgFields(params)
	raw, _ := json.Marshal(fields)

	return string(raw), header != ""
}

func mergeAWG(params, options string, imported bool) (string, error) {
	if options == "" {
		return params, nil
	}

	fields, header := awgFields(params)
	if imported {
		clear(fields)
	}

	if err := json.Unmarshal([]byte(options), &fields); err != nil {
		return "", err
	}

	var out strings.Builder
	if header != "" {
		fmt.Fprintf(&out, "HeaderProtectionKey = %s\n", header)
	}

	for _, name := range domain.AWGFields() {
		if value := fields[name]; value != "" {
			fmt.Fprintf(&out, "%s = %s\n", name, value)
		}
	}

	return out.String(), nil
}

func (n *Agent) reportObfuscation(v domain.Resource, st *domain.Status) {
	if !v.ImportedAWG {
		return
	}

	if p, err := n.linkProfile(v.Link()); err == nil {
		st.AWGProfile, st.ProtectedHeader = publicAWGProfile(p.Parameters)
	}
}
