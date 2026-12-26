package master

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
	"uuid"

	"github.com/wireguild/netaro/internal/nodestore"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/wireguild/netaro/internal/domain"
)

const (
	removeAction = "remove"
	passkeyPath  = "/console/passkeys"
	beginKey     = "register"
	finishKey    = saveAction
	beginLogin   = "assert"
	finishLogin  = "verify"
)

type passkey struct {
	ID         uuid.UUID
	Name       string
	Origin     string
	Credential webauthn.Credential
}
type keyRing struct {
	Handle   []byte
	Keys     []passkey
	Required bool
	Disabled bool `json:",omitempty"`
}

type ceremony struct {
	Data   webauthn.SessionData
	Origin string
	Owner  string
	Name   string
	Until  int64
}

func (k keyRing) WebAuthnID() []byte          { return k.Handle }
func (k keyRing) WebAuthnName() string        { return "Netaro admin" }
func (k keyRing) WebAuthnDisplayName() string { return "Netaro administrator" }
func (k keyRing) WebAuthnCredentials() []webauthn.Credential {
	credentials := make([]webauthn.Credential, len(k.Keys))
	for i, key := range k.Keys {
		credentials[i] = key.Credential
	}

	return credentials
}

func (n *Master) keys(r *http.Request) (keyRing, error) {
	var ring keyRing
	if n.DB == nil {
		return ring, nil
	}

	raw, found, err := n.ReadPasskeys(r.Context())
	if !found && err == nil {
		return ring, nil
	}

	if err == nil {
		err = json.Unmarshal(raw, &ring)
	}

	return ring, err
}

func (n *Master) saveKeys(r *http.Request, k keyRing) error {
	body, err := json.Marshal(k)
	if err != nil {
		return err
	}

	// A login updates credential counters. startSession logs the login itself.
	if action := r.PostForm.Get("action"); action != finishLogin && action != "" {
		return n.applyAdminChange(r, "passkey-"+action, nodestore.Passkeys(body))
	}

	err = n.SavePasskeyCounter(r.Context(), body)

	return err
}

func (n *Master) keyOrigin(r *http.Request) string {
	origin := "https://" + r.Host

	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Host != r.Host || r.TLS == nil {
		return ""
	}

	if u.Hostname() == clusterHost {
		return origin
	}

	if web := n.web.identity.Load(); web != nil && web.host == u.Hostname() {
		return origin
	}

	return ""
}

func (k keyRing) status(origin string, active bool) any {
	type info struct {
		ID     uuid.UUID
		Name   string
		Origin string
	}

	var keys []info

	available := false

	for _, v := range k.Keys {
		if v.Origin == origin {
			available = true
		}

		if active {
			keys = append(keys, info{v.ID, v.Name, v.Origin})
		}
	}

	return struct {
		Keys      []info
		Available bool
		Required  bool
		Disabled  bool
	}{keys, available && !k.Disabled, k.Required, k.Disabled}
}

// All ceremonies and credential updates are serialized by adminAuth.
func (n *Master) passkeys(w http.ResponseWriter, r *http.Request, k keyRing, owner string, now int64, browser ed25519.PublicKey) {
	a := &n.auth
	current, active := a.sessions[owner]
	origin := n.keyOrigin(r)

	w.Header().Set("Content-Type", jsonType)

	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(k.status(origin, active))
		return
	}

	if r.Method != http.MethodPost || origin == "" || r.Header.Get("Origin") != origin || a.limited(now) {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	action := r.PostForm.Get("action")

	login := action == beginLogin || action == finishLogin
	if login {
		owner = "browser:" + string(browser)
	} else if !active || (k.Required && current.KeyID == uuid.Nil()) {
		a.failures++

		http.Error(w, "denied", http.StatusForbidden)

		return
	}

	result, err := n.keyAction(r, &k, action, origin, owner, now)
	if err != nil {
		a.failures++

		n.accountEvent(r, "passkey-denied")
		http.Error(w, "denied", http.StatusForbidden)

		return
	}

	if action == finishLogin {
		id, ok := result.(uuid.UUID)
		if !ok || id == uuid.Nil() {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}

		n.startSession(w, r, now, id, browser)

		return
	}

	if result != nil {
		_ = json.NewEncoder(w).Encode(result)
		return
	}

	clear(a.ceremonies)
	w.WriteHeader(http.StatusNoContent)
}

func (n *Master) keyAction(r *http.Request, k *keyRing, action, origin string, owner string, now int64) (any, error) {
	if action == "enable" || action == "disable" {
		return nil, n.toggleKeys(r, k, owner, action == "disable")
	}

	if k.Disabled && action != removeAction {
		return nil, domain.ErrInvalid
	}

	if action == removeAction || action == policyField {
		return nil, n.changeKeys(r, k, origin, owner)
	}

	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}

	rp, err := webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "Netaro", RPOrigins: []string{origin}, AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}})
	if err != nil {
		return nil, err
	}

	if action == beginKey || action == beginLogin {
		return n.beginCeremony(r, *k, rp, action, origin, owner, now)
	}

	token := r.PostForm.Get("token")
	c, ok := n.auth.ceremonies[token]
	delete(n.auth.ceremonies, token)

	if !ok || c.Until <= now || c.Origin != origin || c.Owner != owner {
		return nil, domain.ErrInvalid
	}

	raw := []byte(r.PostForm.Get("credential"))
	if action == finishKey && c.Name != "" {
		return nil, n.addKey(r, k, rp, c, raw)
	}

	if action != finishLogin || c.Name != "" {
		return nil, domain.ErrInvalid
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return nil, err
	}

	key, err := rp.ValidateLogin(*k, c.Data, parsed)
	if err != nil || !key.Flags.UserVerified || key.Authenticator.CloneWarning && !key.Flags.BackupEligible {
		return nil, domain.ErrInvalid
	}

	for i, saved := range k.Keys {
		if saved.Origin == origin && bytes.Equal(saved.Credential.ID, key.ID) {
			k.Keys[i].Credential = *key
			return saved.ID, n.saveKeys(r, *k)
		}
	}

	return nil, domain.ErrInvalid
}

func (n *Master) beginCeremony(r *http.Request, k keyRing, rp *webauthn.WebAuthn, action, origin string, owner string, now int64) (any, error) {
	a := &n.auth
	if a.ceremonies == nil {
		a.ceremonies = make(map[string]ceremony)
	}

	for token, c := range a.ceremonies {
		if c.Until <= now {
			delete(a.ceremonies, token)
		}
	}

	if len(a.ceremonies) >= 128 {
		return nil, domain.ErrInvalid
	}

	var (
		options any
		data    *webauthn.SessionData
		err     error
		name    string
	)
	if action == beginKey {
		name = strings.TrimSpace(r.PostForm.Get("name"))
		if name == "" || !utf8.ValidString(name) || len(name) > 128 || len(k.Keys) >= 16 {
			return nil, domain.ErrInvalid
		}

		if len(k.Handle) == 0 {
			k.Handle = make([]byte, 32)
			rand.Read(k.Handle)
		}

		var exclude []protocol.CredentialDescriptor
		for _, v := range k.Keys {
			exclude = append(exclude, v.Credential.Descriptor())
		}

		options, data, err = rp.BeginRegistration(k, webauthn.WithExclusions(exclude), webauthn.WithCredentialParameters([]protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA}}))
	} else {
		k.Keys = slices.DeleteFunc(slices.Clone(k.Keys), func(p passkey) bool { return p.Origin != origin })
		options, data, err = rp.BeginLogin(k, webauthn.WithUserVerification(protocol.VerificationRequired))
	}

	if err != nil {
		return nil, err
	}

	token := rand.Text()
	a.ceremonies[token] = ceremony{*data, origin, owner, name, now + 120}

	return struct {
		Token   string
		Options any
	}{token, options}, nil
}

func (n *Master) addKey(r *http.Request, k *keyRing, rp *webauthn.WebAuthn, c ceremony, raw []byte) error {
	if len(k.Handle) == 0 {
		k.Handle = c.Data.UserID
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return err
	}

	key, err := rp.CreateCredential(*k, c.Data, parsed)
	if err != nil || !key.Flags.UserVerified {
		return domain.ErrInvalid
	}

	public, err := webauthncose.ParsePublicKey(key.PublicKey)
	if _, ok := public.(webauthncose.OKPPublicKeyData); err != nil || !ok {
		return domain.ErrInvalid
	}

	for _, v := range k.Keys {
		if bytes.Equal(key.ID, v.Credential.ID) {
			return domain.ErrInvalid
		}
	}

	k.Keys = append(k.Keys, passkey{domain.NewID(), c.Name, c.Origin, *key})

	return n.saveKeys(r, *k)
}

func (n *Master) changeKeys(r *http.Request, k *keyRing, origin string, owner string) error {
	current := n.auth.sessions[owner].KeyID

	if r.PostForm.Get("action") == policyField {
		required := r.PostForm.Get("required")
		if required != "true" && required != "false" || current == uuid.Nil() {
			return domain.ErrInvalid
		}

		k.Required = required == "true"
	} else {
		id := domain.LookupID(r.PostForm.Get("id"))
		count := len(k.Keys)

		k.Keys = slices.DeleteFunc(k.Keys, func(v passkey) bool { return v.ID == id })
		if len(k.Keys) == count || k.Required && id == current {
			return domain.ErrInvalid
		}
	}

	if k.Required && !slices.ContainsFunc(k.Keys, func(v passkey) bool { return v.ID == current && v.Origin == origin }) {
		return domain.ErrInvalid
	}

	if err := n.saveKeys(r, *k); err != nil {
		return err
	}

	for id := range n.auth.sessions {
		if id != owner || current == domain.LookupID(r.PostForm.Get("id")) && current != uuid.Nil() {
			delete(n.auth.sessions, id)
		}
	}

	return nil
}

func (n *Master) allowLogin(w http.ResponseWriter, r *http.Request, key string, now int64, browser ed25519.PublicKey) bool {
	if _, active := n.auth.sessions[key]; active && r.URL.Path != passkeyPath && r.URL.Path != loginPath {
		return true
	}

	k, err := n.keys(r)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return false
	}

	if r.URL.Path == passkeyPath {
		n.passkeys(w, r, k, key, now, browser)
		return false
	}

	if k.Required {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			http.Redirect(w, r, n.panelBase+loginPath, http.StatusSeeOther)
		} else {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}

		return false
	}

	return true
}

// Called under adminAuth so the login policy cannot change between the
// origin check and certificate rotation.
func (n *Master) checkKeyDomain(r *http.Request, next *webIdentity) error {
	ring, err := n.keys(r)
	if err != nil || !ring.Required {
		return err
	}

	for _, key := range ring.Keys {
		u, e := url.Parse(key.Origin)
		if e == nil && (u.Hostname() == clusterHost || next != nil && u.Hostname() == next.host) {
			return nil
		}
	}

	return domain.ErrInvalid
}

func (n *Master) toggleKeys(r *http.Request, k *keyRing, owner string, disabled bool) error {
	if k.Required {
		return domain.ErrInvalid
	}

	k.Disabled = disabled
	if err := n.saveKeys(r, *k); err != nil {
		return err
	}

	for id := range n.auth.sessions {
		if id != owner {
			delete(n.auth.sessions, id)
		}
	}

	return nil
}
