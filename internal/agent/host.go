package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/membudget"
)

type hostRuntime struct {
	history   []domain.DNSObservation
	answers   map[string]answer
	lookup    func(context.Context, string, string) ([]netip.Addr, error)
	localXray bool
	labTarget string
	n         *Agent
	usage     map[uuid.UUID]domain.Status
	execute   func(string, string, ...string) (string, error)
}

func (w *hostRuntime) local(input, tool string, args ...string) (string, error) {
	if w.execute != nil {
		return w.execute(input, tool, args...)
	}

	return runTool(input, tool, args...)
}

func runTool(input, tool string, args ...string) (string, error) {
	return runToolContext(context.Background(), input, tool, args...)
}

const toolTimeout = 4 * time.Second

func runToolContext(parent context.Context, input, tool string, args ...string) (string, error) {
	isNFT := tool == "nft"

	// nft builds an interval tree in a separate process. Return unused
	// heap pages before a large atomic import on a small gateway. Never
	// force a collection for incremental DNS transactions.
	if isNFT && len(input) >= 512<<10 && strings.Contains(input, "flags interval") {
		if total := membudget.Current().Total; total > 0 && total <= 512<<20 {
			debug.FreeOSMemory()
		}
	}

	ctx, cancel := context.WithTimeout(parent, toolTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, tool, args...) // #nosec G702 -- Adapters select the program and pass separate arguments, never a user command line.
	if isNFT && len(args) == 2 && args[0] == "-f" && args[1] == "-" {
		cmd.Cancel = func() error { return cancelNFT(cmd.Process) }
	}

	// Bound pipe draining when a helper leaves a descendant running.
	cmd.WaitDelay = time.Second
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}

	// Run with nil stderr so diagnostics go directly to the null device.
	// Output would capture them in ExitError, and io.Discard would create
	// a pipe that a descendant could keep open beyond WaitDelay.
	var out bytes.Buffer

	cmd.Stdout = &out

	if err := cmd.Run(); err != nil {
		if cause := ctx.Err(); cause != nil && !errors.Is(err, cause) {
			return "", fmt.Errorf("%s failed: %w (%w)", tool, err, cause)
		}

		return "", fmt.Errorf("%s failed: %w", tool, err)
	}

	return strings.TrimSpace(out.String()), nil
}

func (w *hostRuntime) key(id storageKey, generation int, create bool) (*ecdh.PrivateKey, error) {
	old, b, e := w.n.Secret(id)
	if e != nil {
		return nil, e
	}

	return w.loadKey(id, generation, create, old, b)
}

func (w *hostRuntime) loadKey(id storageKey, generation int, create bool, old int, b []byte) (*ecdh.PrivateKey, error) {
	block, e := aes.NewCipher(w.n.Storage)
	if e != nil {
		return nil, e
	}

	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, e
	}

	aad := keyAAD(id, generation)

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

func iface(id uuid.UUID) string { return fmt.Sprintf("nt%x", domain.Digest(id[:])[:6]) }

var errMissingKey = errors.New("missing key generation")

var errForeignInterface = errors.New("foreign interface")

func (w *hostRuntime) owned(id uuid.UUID) (bool, error) {
	name := iface(id)
	if w.execute == nil {
		if alias, exists, ok := linkAlias(name); ok {
			if exists && alias != "netaro:"+w.n.Link.ID.String()+":"+id.String() {
				return false, errForeignInterface
			}

			return exists, nil
		}
	}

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
			if i.Ifalias != "netaro:"+w.n.Link.ID.String()+":"+id.String() {
				return false, errForeignInterface
			}

			return true, nil
		}
	}

	return false, nil
}

type storageKey = nodestore.Key

func entityKey(id uuid.UUID) storageKey { return storageKey{ID: id} }
func namedKey(name string) storageKey   { return storageKey{Name: name} }

func scopedKey(id uuid.UUID, scope string) storageKey { return storageKey{ID: id, Scope: scope} }
func certificateKey(issuer uuid.UUID, subject storageKey, generation int) storageKey {
	subject.Issuer = issuer
	subject.Scope = "cert:" + strconv.Itoa(generation)

	return subject
}

// Authenticate the full SQLite key. UUIDs are fixed width and the
// variable-length name is length-prefixed to separate it from the scope.
func keyAAD(key storageKey, generation int) []byte {
	data := make([]byte, 0, 50+len(key.Name)+len(key.Scope))
	data = append(data, key.ID[:]...)
	data = append(data, key.Issuer[:]...)
	data = binary.AppendVarint(data, int64(generation))
	data = binary.AppendUvarint(data, uint64(len(key.Name)))
	data = append(data, key.Name...)

	return append(data, key.Scope...)
}
