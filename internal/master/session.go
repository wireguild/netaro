package master

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/wireguild/netaro/frontend"
	"github.com/wireguild/netaro/internal/browserproof"
	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"

	"github.com/skip2/go-qrcode"
)

const (
	enableFactor  = "enable"
	disableFactor = "disable"
	changePath    = "/change"
	loginPath     = "/login"
	sessionName   = "__Host-netaro"
	securityPath  = "/console/security"
)

const (
	totpStepSeconds          = 30
	totpSecretBytes          = 32
	securityChangeTTLSeconds = 5 * 60
	maxAdminSessions         = 32
)

type session struct {
	browser ed25519.PublicKey
	KeyID   uuid.UUID
	ID      uuid.UUID
	Client  string
	IP      string
	Issued  int64
	Expires int64
	Current bool
}
type adminAuth struct {
	policyEpoch atomic.Uint64
	proofs      *browserproof.Verifier
	attempts    map[string]attempt
	sync.Mutex
	ceremonies map[string]ceremony
	sessions   map[string]session
	pending    []byte
	proposed   map[string]proposal
	owner      string
	until      int64
	failures   int
	reset      int64
}

type proposal struct {
	digest  []byte
	expires int64
}

func (n *Master) checkPassword(ctx context.Context, p string) (bool, error) {
	if n.DB == nil {
		return false, domain.ErrInvalid
	}

	digest, err := n.AdminDigestContext(ctx)

	return err == nil && hmac.Equal(digest, domain.Digest([]byte(p))), err
}

// Failed preconditions count as a rejection. A database error means the
// password could not be checked and must not count toward the login limit.
func (n *Master) formPassword(r *http.Request, eligible bool) (bool, error) {
	if !eligible {
		return false, nil
	}

	return n.checkPassword(r.Context(), r.PostForm.Get("password"))
}

func otpStep(key []byte, code string, now, after int64) int64 {
	for step := now/totpStepSeconds - 1; step <= now/totpStepSeconds+1; step++ {
		if step <= after || step < 0 {
			continue
		}

		var msg [8]byte
		binary.BigEndian.PutUint64(msg[:], uint64(step))

		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(msg[:])
		sum := mac.Sum(nil)
		offset := sum[len(sum)-1] & 15

		number := (binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff) % 1000000
		if hmac.Equal([]byte(fmt.Sprintf("%06d", number)), []byte(code)) {
			return step
		}
	}

	return -1
}

func (n *Master) storageBox() (cipher.AEAD, error) {
	block, err := aes.NewCipher(n.Storage)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}

func (n *Master) factor(r *http.Request) ([]byte, int64, error) {
	if n.DB == nil {
		return nil, 0, nil
	}

	encrypted, step, found, err := n.ReadFactor(r.Context())
	if !found && err == nil {
		return nil, 0, nil
	}

	if err != nil {
		return nil, 0, err
	}

	box, err := n.storageBox()
	if err != nil {
		return nil, 0, err
	}

	raw, err := box.Open(nil, nil, encrypted, []byte(sessionName))
	if err != nil || len(raw) != totpSecretBytes {
		return nil, 0, domain.ErrInvalid
	}

	return raw, step, nil
}

// RFC 9110 §11.6.1. Only the API accepts Bearer credentials. The
// private challenge identifies the panel's signed browser session.
func unauthorized(w http.ResponseWriter, r *http.Request) {
	challenge := `NetaroSession realm="Netaro"`
	if r.URL.Path == apiPath && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		challenge = `Bearer realm="Netaro"`
	}

	w.Header().Set("WWW-Authenticate", challenge)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func bearerToken(header string) string {
	scheme, token, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}

	// RFC 9110 §11.4 permits one or more SP, not arbitrary whitespace.
	return strings.TrimLeft(token, " ")
}

func (n *Master) authorize(w http.ResponseWriter, r *http.Request) bool {
	if n.publicAsset(w, r) {
		return false
	}

	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case templatesPath, maintenancePath, accessPath, "/console/invite", "/console/backup", "/console/cancel", "/console/share", integrationPath, httpsPath, loginPath, securityPath, passkeyPath:
			if r.ParseForm() != nil {
				http.Error(w, "invalid", http.StatusBadRequest)
				return false
			}
		}
	}

	a := &n.auth
	// SQLite can be busy serving agent sync. Don't hold the session lock
	// while waiting. A policy commit under this lock invalidates pending reads.
	epoch := a.policyEpoch.Load()
	policy, err := n.loginRules(r)

	a.Lock()
	defer a.Unlock()

	if epoch != a.policyEpoch.Load() {
		policy, err = n.loginRules(r)
	}

	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return false
	}

	now := time.Now().Unix()

	ip := remoteIP(r)
	if !policy.permits(ip) {
		http.Error(w, "denied", http.StatusForbidden)
		return false
	}

	source := ip.String()
	apiKey := "api/" + source
	// Explicit API credentials never inherit the ambient browser session.
	if headers := r.Header.Values("Authorization"); len(headers) != 0 {
		token := bearerToken(headers[0])
		if len(headers) != 1 || token == "" {
			unauthorized(w, r)
			return false
		}

		if a.attempts[apiKey].Until > now {
			http.Error(w, "limited", http.StatusTooManyRequests)
			return false
		}

		allowed, err := n.readToken(r, token)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return false
		}

		if allowed {
			return true
		}

		if a.recordFailure(apiKey, policy.APIFailures, policy, now) {
			n.accountEvent(r, "api-block")
		}

		unauthorized(w, r)

		return false
	}

	if a.attempts[source].Until > now && r.Method == http.MethodPost {
		http.Error(w, "limited", http.StatusTooManyRequests)
		return false
	}

	before, reset := a.failures, a.reset
	defer func() {
		// limited may have started a new global window during this request.
		if a.failures > before || a.reset != reset && a.failures > 0 {
			if a.recordFailure(source, policy.LoginFailures, policy, now) {
				n.accountEvent(r, "login-block")
			}
		}
	}()

	return n.authorizeSession(w, r, policy, now)
}

func (n *Master) authorizeSession(w http.ResponseWriter, r *http.Request, policy loginPolicy, now int64) bool {
	path := r.URL.Path

	a := &n.auth
	for key, s := range a.sessions {
		if s.Expires <= now {
			delete(a.sessions, key)
		}
	}

	key := ""
	if cookie, err := r.Cookie(sessionName); err == nil {
		key = string(domain.Digest([]byte(cookie.Value)))
	}

	current, active := a.sessions[key]
	if path == "/" && r.Method == http.MethodGet {
		if active {
			return true
		}

		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, n.panelBase+loginPath, http.StatusSeeOther)
			return false
		}
	}

	if !active || path == loginPath {
		key = ""
		active = false

		if path != loginPath && path != passkeyPath {
			unauthorized(w, r)
			return false
		}
	}

	if a.proofs == nil {
		a.proofs = browserproof.New()
	}

	proofRequest := r

	if n.panelBase != "" {
		// Browser proofs bind to the external path before routing strips the prefix.
		proofRequest = r.WithContext(r.Context())
		externalURL := *r.URL
		externalURL.Path = n.panelBase + externalURL.Path

		if externalURL.RawPath != "" {
			externalURL.RawPath = n.panelBase + externalURL.RawPath
		}

		proofRequest.URL = &externalURL
	}

	browser, err := a.proofs.Verify(w, proofRequest, key, current.browser)
	if err != nil {
		if errors.Is(err, browserproof.ErrProofCacheFull) {
			http.Error(w, "limited", http.StatusTooManyRequests)
		} else {
			unauthorized(w, r)
		}

		return false
	}

	if !n.allowLogin(w, r, key, now, browser) {
		return false
	}

	if active && path != securityPath && path != loginPath {
		if path == accessPath {
			n.accessSettings(w, r, policy, now)
			return false
		}

		return true
	}

	secret, step, err := n.factor(r)
	if err != nil || policy.RequireTOTP && secret == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return false
	}

	if r.Method == http.MethodPost && path == loginPath {
		n.login(w, r, secret, step, now, browser)
		return false
	}

	if active && path == securityPath {
		n.security(w, r, key, secret, step, now, policy.RequireTOTP)
	} else {
		http.NotFound(w, r)
	}

	return false
}

func (a *adminAuth) limited(now int64) bool {
	if now >= a.reset {
		a.failures = 0
		a.reset = now + 60
	}

	return a.failures >= 8
}

func (n *Master) login(w http.ResponseWriter, r *http.Request, secret []byte, step, now int64, browser ed25519.PublicKey) {
	a := &n.auth
	if a.limited(now) {
		http.Error(w, "retry later", http.StatusTooManyRequests)
		return
	}

	valid, err := n.formPassword(r, r.ParseForm() == nil)
	if err != nil {
		unauthorized(w, r)
		return
	}

	if !valid {
		a.failures++

		n.accountEvent(r, "denied")

		unauthorized(w, r)

		return
	}

	if secret != nil {
		code := r.PostForm.Get("code")
		if code == "" {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		next := otpStep(secret, code, now, step)
		if next < 0 {
			a.failures++

			n.accountEvent(r, "denied")

			unauthorized(w, r)

			return
		}

		advanced, err := n.AdvanceFactor(r.Context(), step, next)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		if !advanced {
			unauthorized(w, r)
			return
		}
	}

	n.startSession(w, r, now, uuid.Nil(), browser)
}

func (n *Master) startSession(w http.ResponseWriter, r *http.Request, now int64, id uuid.UUID, browser ed25519.PublicKey) {
	p, err := n.loginRules(r)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	a := &n.auth

	a.failures = 0
	if a.sessions == nil {
		a.sessions = make(map[string]session)
	}

	if len(a.sessions) >= maxAdminSessions {
		var (
			oldest string
			expiry int64
		)
		for k, v := range a.sessions {
			if oldest == "" || v.Expires < expiry {
				oldest, expiry = k, v.Expires
			}
		}

		delete(a.sessions, oldest)
	}

	if id == uuid.Nil() {
		n.accountEvent(r, "login")
	} else {
		n.accountEvent(r, "passkey-"+finishLogin)
	}

	lifetime := p.Minutes * 60
	token := rand.Text()
	a.sessions[string(domain.Digest([]byte(token)))] = session{browser: browser, KeyID: id, ID: uuid.NewV7(), Client: r.UserAgent(), IP: remoteIP(r).String(), Issued: now, Expires: now + int64(lifetime)}
	http.SetCookie(w, &http.Cookie{Name: sessionName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: lifetime})
	w.WriteHeader(http.StatusNoContent)
}

func (n *Master) security(w http.ResponseWriter, r *http.Request, key string, secret []byte, step, now int64, requireTOTP bool) {
	a := &n.auth

	w.Header().Set("Content-Type", jsonType)

	if r.Method == http.MethodGet {
		sessions := make([]session, 0, len(a.sessions))
		for k, s := range a.sessions {
			s.Current = k == key
			sessions = append(sessions, s)
		}

		_ = json.NewEncoder(w).Encode(struct {
			TOTP     bool
			Required bool
			Sessions []session
		}{secret != nil, requireTOTP, sessions})

		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	op := r.PostForm.Get("action")
	switch op {
	case "generate", "change-password":
		n.rotateAdmin(w, r, key, op, now)
		return
	case "logout":
		delete(a.sessions, key)
		http.SetCookie(w, &http.Cookie{Name: sessionName, MaxAge: -1, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	case "terminate-others":
		for k := range a.sessions {
			if k != key {
				delete(a.sessions, k)
			}
		}
	case "terminate":
		id, valid := domain.ParseID(r.PostForm.Get("id"))
		for k, s := range a.sessions {
			if valid && s.ID == id {
				delete(a.sessions, k)
			}
		}
	case "prepare":
		if secret != nil {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}

		a.owner = key
		a.pending = make([]byte, totpSecretBytes)
		_, _ = rand.Read(a.pending)
		a.until = now + securityChangeTTLSeconds
		seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(a.pending)

		png, err := qrcode.Encode("otpauth://totp/Netaro:admin?issuer=Netaro&algorithm=SHA256&secret="+seed, qrcode.Medium, 256)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		_ = json.NewEncoder(w).Encode(struct {
			Seed string
			QR   string
		}{seed, base64.StdEncoding.EncodeToString(png)})

		return
	case enableFactor, disableFactor:
		if a.limited(now) {
			http.Error(w, "retry later", http.StatusTooManyRequests)
			return
		}

		allowed := a.owner == key

		if op == disableFactor {
			var err error

			allowed, err = n.formPassword(r, !requireTOTP)
			if err != nil {
				http.Error(w, "invalid", http.StatusForbidden)
				return
			}
		}

		if allowed {
			var err error

			allowed, err = n.setFactor(r, secret, step, now, op)
			if err != nil {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
		}

		if !allowed {
			a.failures++

			n.accountEvent(r, "denied")

			http.Error(w, "invalid", http.StatusForbidden)

			return
		}

		a.pending = nil
		clear(a.sessions)
		w.WriteHeader(http.StatusNoContent)

		return
	default:
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}

	n.accountEvent(r, op)
	w.WriteHeader(http.StatusNoContent)
}

// setFactor reports whether the code was valid. A storage error rolls
// back the change without charging the login attempt limit.
func (n *Master) setFactor(r *http.Request, key []byte, step, now int64, op string) (bool, error) {
	code := r.PostForm.Get("code")
	if op == disableFactor && key != nil && otpStep(key, code, now, step) >= 0 {
		return true, n.applyAdminChange(r, op, nodestore.DisableFactor())
	}

	if op != enableFactor || key != nil || n.auth.until <= now || len(n.auth.pending) != totpSecretBytes {
		return false, nil
	}

	next := otpStep(n.auth.pending, code, now, 0)
	if next < 0 {
		return false, nil
	}

	box, err := n.storageBox()
	if err != nil {
		return false, err
	}

	encrypted := box.Seal(nil, nil, n.auth.pending, []byte(sessionName)) // #nosec G407 -- NewGCMWithRandomNonce requires a nil nonce.

	return true, n.applyAdminChange(r, op, nodestore.EnableFactor(encrypted, next))
}

func (n *Master) publicAsset(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if r.Method != http.MethodGet {
		return false
	}

	if path == loginPath {
		return n.serveConsole(w, r)
	}

	if !strings.HasPrefix(path, "/console/assets/") && path != "/console/netaro.png" {
		return false
	}

	info, e := fs.Stat(frontend.Files(), strings.TrimPrefix(path, "/console/"))

	if e != nil || info.IsDir() {
		return false
	}

	if strings.HasPrefix(path, "/console/assets/") {
		serveAsset(w, r)
		return true
	}

	return n.serveConsole(w, r)
}

// The operator saves the generated password before committing the change.
// A dropped response cannot strand the operator without the new credential.
func (n *Master) rotateAdmin(w http.ResponseWriter, r *http.Request, key, op string, now int64) {
	a := &n.auth
	if _, active := a.sessions[key]; !active {
		http.Error(w, "session required", http.StatusForbidden)
		return
	}

	if op == "generate" {
		if a.proposed == nil {
			a.proposed = make(map[string]proposal)
		}

		for k, p := range a.proposed {
			if _, ok := a.sessions[k]; !ok || p.expires <= now {
				delete(a.proposed, k)
			}
		}

		next := nodestore.NewAdminPassword()
		a.proposed[key] = proposal{domain.Digest([]byte(next)), now + securityChangeTTLSeconds}
		_ = json.NewEncoder(w).Encode(next)

		return
	}

	next, ok := a.proposed[key]

	valid, err := n.formPassword(r, ok && next.expires > now && !a.limited(now))
	if err != nil {
		http.Error(w, "invalid", http.StatusForbidden)
		return
	}

	if !valid || !hmac.Equal(next.digest, domain.Digest([]byte(r.PostForm.Get("confirm")))) {
		a.failures++

		http.Error(w, "invalid", http.StatusForbidden)

		return
	}

	if err := n.applyAdminChange(r, op, nodestore.PasswordDigest(next.digest)); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	clear(a.sessions)
	clear(a.proposed)
	w.WriteHeader(http.StatusNoContent)
}
