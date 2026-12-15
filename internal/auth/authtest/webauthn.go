package authtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Authenticator produces WebAuthn responses with a generated test-only key.
type Authenticator struct {
	key      ed25519.PrivateKey
	id       [32]byte
	count    uint32
	backedUp bool
}

// NewAuthenticator creates a test WebAuthn authenticator.
func NewAuthenticator(t testing.TB) *Authenticator {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var id [32]byte
	rand.Read(id[:])

	return &Authenticator{key: key, id: id}
}

// BackupEligible simulates a synced credential with no signature counter.
func (a *Authenticator) BackupEligible() {
	a.backedUp = true
}

// Register builds a registration response for origin.
func (a *Authenticator) Register(t testing.TB, options any, origin string) []byte {
	t.Helper()

	public, ok := a.key.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected Ed25519 public key")
	}

	key, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(public)})
	if err != nil {
		t.Fatal(err)
	}

	authData := append(a.attestedData(origin, 0x45), make([]byte, 16)...)
	authData = append(binary.BigEndian.AppendUint16(authData, uint16(len(a.id))), a.id[:]...)
	authData = append(authData, key...)

	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "authData": authData, "attStmt": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.RawURLEncoding.EncodeToString

	return a.response(t, map[string]string{
		"clientDataJSON": b64(clientData(t, options, origin, "webauthn.create")), "attestationObject": b64(attestation),
	})
}

// Assert builds an assertion for a WebAuthn challenge.
func (a *Authenticator) Assert(t testing.TB, options any, origin string, verified bool) []byte {
	t.Helper()

	if !a.backedUp {
		a.count++
	}

	flags := byte(0x01)
	if verified {
		flags |= 0x04
	}

	authData := a.attestedData(origin, flags)
	client := clientData(t, options, origin, "webauthn.get")
	hash := sha256.Sum256(client)
	signature := ed25519.Sign(a.key, append(append([]byte(nil), authData...), hash[:]...))
	b64 := base64.RawURLEncoding.EncodeToString

	return a.response(t, map[string]string{
		"clientDataJSON": b64(client), "authenticatorData": b64(authData), "signature": b64(signature),
	})
}

func (a *Authenticator) attestedData(origin string, flags byte) []byte {
	u, _ := url.Parse(origin)
	digest := sha256.Sum256([]byte(u.Hostname()))

	if a.backedUp {
		flags |= 0x18
	}

	return binary.BigEndian.AppendUint32(append(digest[:], flags), a.count)
}

func (a *Authenticator) response(t testing.TB, response map[string]string) []byte {
	t.Helper()

	id := base64.RawURLEncoding.EncodeToString(a.id[:])

	return marshalCredential(t, map[string]any{"id": id, "rawId": id, "type": "public-key", "response": response})
}

func clientData(t testing.TB, options any, origin, ceremony string) []byte {
	t.Helper()

	raw, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}

	var opt struct {
		PublicKey struct{ Challenge string }
	}
	if err := json.Unmarshal(raw, &opt); err != nil || opt.PublicKey.Challenge == "" {
		t.Fatalf("read WebAuthn challenge: %v", err)
	}

	return marshalCredential(t, map[string]any{"type": ceremony, "origin": origin, "challenge": opt.PublicKey.Challenge})
}

func marshalCredential(t testing.TB, value any) []byte {
	t.Helper()

	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}
