package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

// HTTP headers for browser proofs and nonce challenges.
const (
	ProofHeader = "DPoP"
	NonceHeader = "DPoP-Nonce"
	proofTTL    = time.Minute
	clockSkew   = 2 * time.Minute
	// 1,000 requests/s for a full nonce lifetime plus burst headroom.
	maxProofs = 65536
)

const (
	proofIDSize       = 16
	nonceExpiryBytes  = 8 // Big-endian Unix seconds.
	nonceRandomBytes  = 16
	noncePayloadBytes = nonceExpiryBytes + nonceRandomBytes
	nonceBytes        = noncePayloadBytes + sha256.Size
)

type proofState struct {
	key   func() []byte
	cache proofCache
}

type proofClaims struct {
	Method string `json:"htm"`
	URI    string `json:"htu"`
	Query  string `json:"netaro_query"`
	ID     string `json:"jti"`
	Issued int64  `json:"iat"`
	Nonce  string `json:"nonce"`
}

type proofKey struct {
	Type  string `json:"kty"`
	Curve string `json:"crv"`
	X     string `json:"x"`
}

type proofHeader struct {
	Type string   `json:"typ"`
	Alg  string   `json:"alg"`
	Key  proofKey `json:"jwk"`
}

type requestIdentityKey struct{}

func newProofState() proofState {
	return proofState{cache: proofCache{limit: maxProofs}, key: sync.OnceValue(func() []byte { return data.Random(32) })}
}

// WithRequestIdentity attaches an identity obtained from a verified request
// or from the authenticated cluster transport.
func WithRequestIdentity(ctx context.Context, identity string) context.Context {
	return context.WithValue(ctx, requestIdentityKey{}, identity)
}

// RequestIdentity returns the request identity stored in ctx.
func RequestIdentity(ctx context.Context) string {
	identity, _ := ctx.Value(requestIdentityKey{}).(string)
	return identity
}

// LoginKey verifies that the client can use the key it wants to bind to a new session.
func (a *Service) LoginKey(w http.ResponseWriter, r *http.Request) ed25519.PublicKey {
	proof, key := requestProof(r, time.Now())
	if key == nil || a.acceptProof(w, proof, key, "") != nil {
		return nil
	}

	return key
}

// AuthorizeBrowser distinguishes invalid credentials from exhausted proof capacity.
func (a *Service) AuthorizeBrowser(w http.ResponseWriter, r *http.Request, session string) (string, error) {
	proof, key := requestProof(r, time.Now())

	if key != nil && key.Equal(a.sessionKey(r.Context(), session)) {
		err := a.acceptProof(w, proof, key, session)
		if err == nil {
			return jwtEncoding().EncodeToString(key), nil
		}

		if !errors.Is(err, ErrUnauthorized) || w.Header().Get(NonceHeader) != "" {
			return "", err
		}
	}

	a.FailedBrowser(r.RemoteAddr, false)

	return "", ErrUnauthorized
}

func (a *Service) acceptProof(w http.ResponseWriter, proof proofClaims, key ed25519.PublicKey, session string) error {
	now := time.Now()

	nonce, err := jwtEncoding().DecodeString(proof.Nonce)
	if err == nil && len(nonce) == nonceBytes {
		seconds := binary.BigEndian.Uint64(nonce[:nonceExpiryBytes])
		if seconds > math.MaxInt64 {
			seconds = 0
		}

		expires := time.Unix(int64(seconds), 0)
		if expires.After(now) && hmac.Equal(nonce[noncePayloadBytes:], a.proofs.nonceMAC(nonce[:noncePayloadBytes], key, session)) {
			// A repeated login proof can only obtain a session bound to the same key.
			// Keep the replay cache for authenticated requests, so anonymous traffic cannot fill it.
			if session == "" {
				return nil
			}

			retry, err := a.proofs.cache.reserve(proof.ID, key, expires.Unix())
			if errors.Is(err, ErrProofCacheFull) {
				w.Header().Set("Retry-After", strconv.FormatInt(retry, 10))
			}

			return err
		}
	}

	nonce = binary.BigEndian.AppendUint64(nil, uint64(max(0, now.Add(proofTTL).Unix())))
	nonce = append(nonce, data.Random(nonceRandomBytes)...)
	nonce = append(nonce, a.proofs.nonceMAC(nonce, key, session)...)
	w.Header().Set(NonceHeader, jwtEncoding().EncodeToString(nonce))
	w.Header().Set("Netaro-Dpop-Nonce-Ttl", strconv.FormatInt(int64(proofTTL/time.Second), 10))

	return ErrUnauthorized
}

func (p *proofState) nonceMAC(nonce []byte, key ed25519.PublicKey, session string) []byte {
	mac := hmac.New(sha256.New, p.key())
	_, _ = mac.Write(nonce)
	_, _ = mac.Write(key)
	_, _ = mac.Write([]byte(sessionDigest(session)))

	return mac.Sum(nil)
}

func requestProof(r *http.Request, now time.Time) (proofClaims, ed25519.PublicKey) {
	const maxProofHeaderBytes = 4096

	var claims proofClaims

	values := r.Header.Values(ProofHeader)
	if len(values) != 1 || len(values[0]) > maxProofHeaderBytes {
		return claims, nil
	}

	head, rest, ok := strings.Cut(values[0], ".")

	body, sig, separated := strings.Cut(rest, ".")
	if !ok || !separated {
		return claims, nil
	}

	header, ok := decodeProofJSON[proofHeader](head)
	if !ok || header.Type != "dpop+jwt" || header.Alg != "Ed25519" || header.Key.Type != "OKP" || header.Key.Curve != "Ed25519" {
		return claims, nil
	}

	key, err := jwtEncoding().DecodeString(header.Key.X)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return claims, nil
	}

	claims, ok = decodeProofJSON[proofClaims](body)
	if !ok || claims.Method != r.Method || claims.URI != proofURI(r) || claims.Query != r.URL.RawQuery ||
		claims.Issued < now.Add(-clockSkew).Unix() || claims.Issued > now.Add(clockSkew).Unix() {
		return claims, nil
	}

	id, err := jwtEncoding().DecodeString(claims.ID)
	if err != nil || len(id) != proofIDSize {
		return claims, nil
	}

	signature, err := jwtEncoding().DecodeString(sig)
	if err != nil || !ed25519.Verify(key, []byte(values[0][:len(head)+1+len(body)]), signature) {
		return claims, nil
	}

	return claims, ed25519.PublicKey(key)
}

func jwtEncoding() *base64.Encoding { return base64.RawURLEncoding.Strict() }

func decodeProofJSON[T any](part string) (T, bool) {
	var value T

	raw, err := jwtEncoding().DecodeString(part)
	if err != nil || json.Unmarshal(raw, &value, json.RejectUnknownMembers(true)) != nil {
		return value, false
	}

	return value, true
}

func proofURI(r *http.Request) string {
	scheme, port := "http", ":80"
	if r.TLS != nil {
		scheme, port = "https", ":443"
	}

	host := strings.TrimSuffix(strings.ToLower(r.Host), port)

	return scheme + "://" + host + r.URL.EscapedPath()
}
