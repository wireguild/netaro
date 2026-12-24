package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/domain"
)

type hostRuntime struct {
	history   []domain.DNSObservation
	answers   map[string]answer
	lookup    func(context.Context, string, string) ([]netip.Addr, error)
	localXray bool
	labTarget string
	n         *Agent
	usage     map[string]domain.Status
	execute   func(string, string, ...string) (string, error)
}

func (w *hostRuntime) local(input, tool string, args ...string) (string, error) {
	if w.execute != nil {
		return w.execute(input, tool, args...)
	}

	return runTool(input, tool, args...)
}

func runTool(input, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, tool, args...) // #nosec G702 -- Adapters select the program and pass separate arguments, never a user command line.
	// Bound pipe draining when a helper leaves a descendant running.
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(input)
	// Output otherwise retains engine diagnostics (possibly credentials) in ExitError.
	cmd.Stderr = io.Discard

	out, e := cmd.Output()
	if e != nil {
		return "", fmt.Errorf("%s failed: %w", tool, e)
	}

	return strings.TrimSpace(string(out)), nil
}

func (w *hostRuntime) key(id string, generation int, create bool) (*ecdh.PrivateKey, error) {
	old, b, e := w.n.Secret(id)
	if e != nil {
		return nil, e
	}

	return w.loadKey(id, generation, create, old, b)
}

func (w *hostRuntime) loadKey(id string, generation int, create bool, old int, b []byte) (*ecdh.PrivateKey, error) {
	block, e := aes.NewCipher(w.n.Storage)
	if e != nil {
		return nil, e
	}

	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, e
	}

	aad := []byte(fmt.Sprintf("%s/%d", id, generation))

	if old == generation {
		raw, e := aead.Open(nil, nil, b, aad)
		if e != nil {
			return nil, e
		}

		return ecdh.X25519().NewPrivateKey(raw)
	}

	if !create || generation <= old {
		return nil, errMissingKey
	}

	key, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}

	e = w.n.SaveSecret(id, generation, aead.Seal(nil, nil, key.Bytes(), aad)) // #nosec G407 -- NewGCMWithRandomNonce generates the nonce and requires a nil argument.

	return key, e
}

func public(k *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func iface(id string) string { return fmt.Sprintf("nt%x", domain.Digest([]byte(id))[:6]) }

var errMissingKey = errors.New("missing key generation")

var errForeignInterface = errors.New("foreign interface")

func (w *hostRuntime) owned(id string) (bool, error) {
	name := iface(id)

	out, e := w.local("", "ip", "-j", "link", "show")
	if e != nil {
		return false, e
	}

	var all []struct {
		Ifname  string
		Ifalias string
	}
	if e = json.Unmarshal([]byte(out), &all); e != nil {
		return false, e
	}

	for _, i := range all {
		if i.Ifname == name {
			if i.Ifalias != "netaro:"+w.n.Link.ID+":"+id {
				return false, errForeignInterface
			}

			return true, nil
		}
	}

	return false, nil
}
