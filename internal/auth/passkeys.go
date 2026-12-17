package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/datafile"
	"github.com/wireguild/netaro/internal/store"
)

// Passkey policies for administrator login.
const (
	PasskeysOff         = "off"
	PasskeysOptional    = "optional"
	PasskeysRequired    = "required"
	passkeyFile         = "passkeys.json"
	PasskeysDocument    = documentPrefix + passkeyFile
	passkeyTTL          = 2 * time.Minute
	maxPasskeys         = 16
	maxPasskeyNameRunes = 80
	passkeyUserIDBytes  = 32
)

// Errors returned by passkey registration and authentication.
var (
	ErrPasskeyRequired = errors.New("passkey required")
	ErrPasskeyInvalid  = errors.New("invalid or expired passkey confirmation")
	ErrPasskeyOrigin   = errors.New("passkeys require the configured HTTPS origin")
	ErrPasskeyPolicy   = errors.New("invalid passkey configuration")
)

// PasskeyInfo describes a registered passkey.
type PasskeyInfo struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Added time.Time  `json:"added"`
	Used  *time.Time `json:"used,omitempty"`
}

// PasskeyStatus summarizes the administrator’s passkeys.
type PasskeyStatus struct {
	Mode     string        `json:"mode"`
	Origin   string        `json:"origin,omitempty"`
	Verified bool          `json:"verified"`
	Keys     []PasskeyInfo `json:"keys,omitempty"`
}

// PasskeyOptions contains the options for a WebAuthn ceremony.
type PasskeyOptions struct {
	ID      string `json:"id"`
	Options any    `json:"options"`
}

type passkeyEntry struct {
	Credential webauthn.Credential `json:"credential"`
	Name       string              `json:"name"`
	Added      time.Time           `json:"added"`
	Used       *time.Time          `json:"used,omitempty"`
}

const (
	passkeyPurposeRegister = "register"
	passkeyPurposeLogin    = "login"
	passkeyPurposeConfirm  = "confirm"
)

type passkeyExchange struct {
	Purpose, Scope, Origin, Generation string
	Name                               string
	UserID                             []byte
	Expires                            time.Time
	Data                               webauthn.SessionData
}

type passkeyState struct {
	Mode       string         `json:"mode,omitempty"`
	Origin     string         `json:"origin,omitempty"`
	UserID     []byte         `json:"user_id,omitempty"`
	Generation string         `json:"generation,omitempty"`
	Verified   bool           `json:"verified,omitempty"`
	Keys       []passkeyEntry `json:"keys,omitempty"`
}

// WebAuthnID returns the administrator’s user handle.
func (s passkeyState) WebAuthnID() []byte { return s.UserID }

// WebAuthnName returns the WebAuthn account name.
func (s passkeyState) WebAuthnName() string { return "Netaro admin" }

// WebAuthnDisplayName returns the administrator’s display name.
func (s passkeyState) WebAuthnDisplayName() string { return "Netaro administrator" }

// WebAuthnCredentials returns registered credentials for WebAuthn.
func (s passkeyState) WebAuthnCredentials() []webauthn.Credential {
	keys := make([]webauthn.Credential, len(s.Keys))
	for i, key := range s.Keys {
		keys[i] = key.Credential
	}

	return keys
}

// PasskeyOrigin canonicalizes the listener's origin. HTTP is allowed for localhost development.
func PasskeyOrigin(host string, tls bool) string {
	scheme := "https"
	if !tls {
		scheme = "http"
	}

	u, err := url.Parse(scheme + "://" + strings.ToLower(host))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}

	name := u.Hostname()
	if !tls && name != "localhost" {
		ip, err := netip.ParseAddr(name)
		if err != nil || !ip.IsLoopback() {
			return ""
		}
	}

	port := u.Port()
	switch {
	case port == "", tls && port == "443", !tls && port == "80":
		if strings.Contains(name, ":") {
			name = "[" + name + "]"
		}
	default:
		name = net.JoinHostPort(name, port)
	}

	return scheme + "://" + name
}

// PasskeyStatus returns the current passkey inventory.
func (a *Service) PasskeyStatus(ctx context.Context) (PasskeyStatus, error) {
	state, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return PasskeyStatus{}, err
	}

	info := PasskeyStatus{Mode: data.Or(state.Mode, PasskeysOff), Origin: state.Origin, Verified: state.Verified}
	for _, key := range state.Keys {
		id := base64.RawURLEncoding.EncodeToString(key.Credential.ID)
		info.Keys = append(info.Keys, PasskeyInfo{id, key.Name, key.Added, key.Used})
	}

	return info, nil
}

// BeginRegistration starts passkey registration for a browser session.
func (a *Service) BeginRegistration(ctx context.Context, origin, session, name string, request LoginRequest, confirmation string) (PasskeyOptions, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.Authorized(session) {
		return PasskeyOptions{}, ErrUnauthorized
	}

	state, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return PasskeyOptions{}, err
	}

	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxPasskeyNameRunes || len(state.Keys) >= maxPasskeys {
		return PasskeyOptions{}, ErrPasskeyPolicy
	}

	rp, err := passkeyRP(origin)
	if err != nil {
		return PasskeyOptions{}, err
	}

	if state.Mode == "" {
		_, _, update, err := a.verifyLoginCredentials(ctx, request)
		if err != nil {
			return PasskeyOptions{}, err
		}

		if update.name != "" {
			if err := a.writePasskeys(ctx, session, state, state, update, nil, false); err != nil {
				return PasskeyOptions{}, err
			}
		}

		state.UserID = data.Random(passkeyUserIDBytes)
	} else if state.Origin != origin || confirmation != state.Generation {
		return PasskeyOptions{}, ErrPasskeyRequired
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(state.Keys))
	for _, key := range state.Keys {
		exclusions = append(exclusions, key.Credential.Descriptor())
	}

	options, ceremony, err := rp.BeginRegistration(state, webauthn.WithExclusions(exclusions),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		return PasskeyOptions{}, err
	}

	return a.issuePasskey(passkeyExchange{
		Purpose: passkeyPurposeRegister, Scope: sessionDigest(session), Origin: origin,
		Generation: state.Generation, UserID: state.UserID, Name: name, Data: *ceremony,
	}, options)
}

// FinishRegistration verifies the registration response and saves the credential.
func (a *Service) FinishRegistration(ctx context.Context, origin, session, id string, raw []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return err
	}

	challenge, err := a.takePasskey(id, passkeyPurposeRegister, sessionDigest(session), origin, state.Generation)
	if err != nil {
		return err
	}

	old := state
	state.UserID = challenge.UserID
	state.Origin = origin
	state.Mode = data.Or(state.Mode, PasskeysOptional)

	rp, err := passkeyRP(origin)
	if err != nil {
		return err
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil || parsed.Response.CollectedClientData.CrossOrigin {
		return ErrPasskeyInvalid
	}

	key, err := rp.CreateCredential(state, challenge.Data, parsed)
	if err != nil || !key.Flags.UserVerified || len(state.Keys) >= maxPasskeys {
		return ErrPasskeyInvalid
	}

	for _, saved := range state.Keys {
		if bytes.Equal(saved.Credential.ID, key.ID) {
			return ErrPasskeyPolicy
		}
	}

	state.Keys = append(slices.Clone(state.Keys), passkeyEntry{Credential: *key, Name: challenge.Name, Added: time.Now().UTC()})
	state.Generation = data.Token(16)

	return a.writePasskeys(ctx, session, old, state, credentialChange{}, nil, false)
}

// BeginPasskeyAssertion starts login or a confirmation bound to a particular authenticated request.
func (a *Service) BeginPasskeyAssertion(ctx context.Context, origin, scope string, login bool) (PasskeyOptions, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return PasskeyOptions{}, err
	}

	if state.Mode == "" || state.Origin != origin {
		return PasskeyOptions{}, ErrPasskeyOrigin
	}

	rp, err := passkeyRP(origin)
	if err != nil {
		return PasskeyOptions{}, err
	}

	options, ceremony, err := rp.BeginLogin(state, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return PasskeyOptions{}, err
	}

	exchange := passkeyExchange{
		Purpose: passkeyPurposeConfirm, Scope: scope, Origin: origin,
		Generation: state.Generation, Data: *ceremony,
	}
	if login {
		exchange.Purpose = passkeyPurposeLogin
		exchange.Expires = time.Now().Add(passkeyTTL)
		id, err := a.sealPasskeyLogin(exchange)

		return PasskeyOptions{id, options}, err
	}

	return a.issuePasskey(exchange, options)
}

// LoginPasskey checks a passkey assertion for login.
func (a *Service) LoginPasskey(ctx context.Context, origin, id string, raw []byte, request LoginRequest) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(request.Key) != ed25519.PublicKeySize {
		return "", ErrUnauthorized
	}

	old, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return "", err
	}

	challenge, err := a.openPasskeyLogin(id)
	if err != nil || old.Mode == "" || challenge.Generation != old.Generation || challenge.Origin != origin ||
		challenge.Scope != base64.RawURLEncoding.EncodeToString(request.Key) || a.usedPasskeyLogin(challenge.Data.Challenge, false) {
		return "", ErrPasskeyInvalid
	}

	state, err := validatePasskey(origin, challenge.Data, old, raw)
	if err != nil {
		return "", err
	}

	if a.usedPasskeyLogin(challenge.Data.Challenge, true) {
		return "", ErrPasskeyInvalid
	}

	state.Verified = true

	password, err := a.read(passwordFile)
	if err != nil {
		return "", err
	}

	totp, err := a.read(totpFile)
	if err != nil {
		return "", err
	}

	value, err := json.Marshal(state)
	if err != nil {
		return "", err
	}

	doc, err := data.Decode(bytes.NewReader(value))
	if err != nil {
		return "", err
	}

	session, err := a.commitSession(ctx, password, totp, "", request.Key, newSessionClient(request.Remote, request.UserAgent),
		credentialChange{name: passkeyFile, value: doc, passkeys: &old})
	if err == nil {
		a.Audit(SecurityEvent{Kind: "passkey_login", IP: request.Remote})
	}

	return session, err
}

// ConfirmPasskey checks an assertion for the requested session and scope.
func (a *Service) ConfirmPasskey(ctx context.Context, origin, session, scope, id string, raw []byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	old, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return "", err
	}

	challenge, err := a.takePasskey(id, passkeyPurposeConfirm, scope, origin, old.Generation)
	if err != nil {
		return "", err
	}

	state, err := validatePasskey(origin, challenge.Data, old, raw)
	if err != nil {
		return "", err
	}

	return state.Generation, a.writePasskeys(ctx, session, old, state, credentialChange{}, nil, false)
}

// ChangePasskeys applies a confirmed change to registered passkeys.
func (a *Service) ChangePasskeys(ctx context.Context, session, confirmation, mode, id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	old, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return err
	}

	if old.Mode == "" || confirmation == "" || old.Generation != confirmation {
		return ErrPasskeyRequired
	}

	state := old
	switch {
	case id != "":
		state.Keys = slices.DeleteFunc(slices.Clone(old.Keys), func(key passkeyEntry) bool {
			return base64.RawURLEncoding.EncodeToString(key.Credential.ID) == id
		})
		if len(state.Keys) == 0 || len(state.Keys) == len(old.Keys) {
			return ErrPasskeyPolicy
		}
	case mode == PasskeysOptional || mode == PasskeysRequired && old.Verified:
		state.Mode = mode
	case mode == PasskeysOff:
		state = passkeyState{}
	default:
		return ErrPasskeyPolicy
	}

	if state.Mode != "" {
		state.Generation = data.Token(16)
	}

	return a.writePasskeys(ctx, session, old, state, credentialChange{}, nil, true)
}

// ResetPasskeys is for the local recovery command.
func (a *Service) ResetPasskeys(ctx context.Context, password string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	old, err := a.readPasskeys(ctx, a.db)
	if err != nil {
		return err
	}

	prior, err := a.read(passwordFile)
	if err != nil {
		return err
	}

	if size := utf8.RuneCountInString(password); size < minPasswordRunes || size > maxPasswordRunes || strings.ContainsRune(password, 0) {
		return ErrPasswordLength
	}

	same, err := a.checkPassword(ctx, password, prior)
	if err != nil {
		return err
	}

	if same {
		return ErrPasswordUnchanged
	}

	record, err := newPasswordRecord(ctx, password)
	if err != nil {
		return err
	}

	if err := a.writePasskeys(ctx, "", old, passkeyState{}, credentialChange{}, record, true); err != nil {
		return err
	}

	clear(a.passkeyPending)
	clear(a.passkeyLogins)
	a.pending, a.pendingSession = "", ""

	return nil
}

func (a *Service) readPasskeys(ctx context.Context, db store.Queryer) (passkeyState, error) {
	var (
		state passkeyState
		err   error
	)
	if a.db != nil {
		state, err = store.Read[passkeyState](ctx, db, PasskeysDocument)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	} else {
		var raw []byte

		raw, err = os.ReadFile(filepath.Join(a.dir, passkeyFile))
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		} else if err == nil {
			err = json.Unmarshal(raw, &state)
		}
	}

	if err == nil && (state.Mode != "" && state.Mode != PasskeysOptional && state.Mode != PasskeysRequired ||
		state.Mode != "" && (len(state.Keys) == 0 || state.Origin == "" || len(state.UserID) != passkeyUserIDBytes || state.Generation == "") ||
		state.Mode == "" && len(state.Keys) != 0) {
		err = ErrPasskeyPolicy
	}

	return state, err
}

func (a *Service) issuePasskey(exchange passkeyExchange, options any) (PasskeyOptions, error) {
	now := time.Now()
	for id, previous := range a.passkeyPending {
		if !previous.Expires.After(now) || previous.Purpose == exchange.Purpose && previous.Scope == exchange.Scope {
			delete(a.passkeyPending, id)
		}
	}

	if len(a.passkeyPending) >= 1024 {
		return PasskeyOptions{}, ErrLoginLocked
	}

	if a.passkeyPending == nil {
		a.passkeyPending = make(map[string]passkeyExchange)
	}

	exchange.Expires = now.Add(passkeyTTL)
	id := data.Token(16)
	a.passkeyPending[id] = exchange

	return PasskeyOptions{id, options}, nil
}

func (a *Service) takePasskey(id, purpose, scope, origin, generation string) (passkeyExchange, error) {
	record, ok := a.passkeyPending[id]
	if !ok || record.Purpose != purpose || record.Scope != scope || record.Origin != origin || record.Generation != generation {
		return passkeyExchange{}, ErrPasskeyInvalid
	}

	delete(a.passkeyPending, id)

	if !record.Expires.After(time.Now()) {
		return passkeyExchange{}, ErrPasskeyInvalid
	}

	return record, nil
}

func (a *Service) validateSessionPasskeys(ctx context.Context, db store.Queryer, current string, change credentialChange) error {
	if current != "" {
		return nil
	}

	saved, err := a.readPasskeys(ctx, db)
	if err != nil {
		return err
	}

	switch {
	case change.passkeys != nil:
		if !reflect.DeepEqual(saved, *change.passkeys) {
			return ErrPasskeyInvalid
		}
	case saved.Mode == PasskeysRequired:
		return ErrPasskeyRequired
	}

	return nil
}

func (a *Service) writePasskeys(ctx context.Context, session string, old, next passkeyState, change credentialChange, resetPassword data.Object, revoke bool) error {
	if a.db == nil {
		return a.writeLocalPasskeys(ctx, session, old, next, change, resetPassword, revoke)
	}

	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer store.Rollback(tx)

	if session != "" && storedSessionKey(ctx, tx, session) == nil {
		return ErrUnauthorized
	}

	saved, err := a.readPasskeys(ctx, tx)
	if err != nil {
		return err
	}

	if !reflect.DeepEqual(old, saved) {
		return ErrPasskeyInvalid
	}

	if a.guard != nil {
		if err := a.guard(ctx, tx, true); err != nil {
			return err
		}
	}

	if change.name != "" {
		if err := store.Write(ctx, tx, documentPrefix+change.name, change.value); err != nil {
			return err
		}
	}

	if resetPassword != nil {
		for name, value := range map[string]data.Object{passwordFile: resetPassword, totpFile: nil} {
			if err := store.Write(ctx, tx, documentPrefix+name, value); err != nil {
				return err
			}
		}

		if err := store.Delete(ctx, tx, LimitsDocument); err != nil {
			return err
		}
	}

	if err := store.Write(ctx, tx, PasskeysDocument, next); err != nil {
		return err
	}

	if revoke {
		if err := ClearSessions(ctx, tx); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (a *Service) writeLocalPasskeys(ctx context.Context, session string, old, next passkeyState, change credentialChange, resetPassword data.Object, revoke bool) error {
	lock, err := a.lockLocalSessions(ctx)
	if err != nil {
		return err
	}
	defer cleanup.Close(lock)

	sessions, err := a.readLocalSessions()
	if err != nil {
		return err
	}

	if session != "" && (sessions.Generation != a.localGeneration(*a.initial.Load()) ||
		!sessions.Tokens[sessionDigest(session)].Expires.After(time.Now())) {
		return ErrUnauthorized
	}

	saved, err := a.readPasskeys(ctx, nil)
	if err != nil {
		return err
	}

	if !reflect.DeepEqual(old, saved) {
		return ErrPasskeyInvalid
	}

	if revoke {
		clear(sessions.Tokens)

		if err := a.writeLocalSessions(sessions); err != nil {
			return err
		}
	}

	if change.name != "" {
		if err := a.writeLocalCredential(change.name, change.value); err != nil {
			return err
		}
	}

	if resetPassword != nil {
		if err := a.writeLocalCredential(passwordFile, resetPassword); err != nil {
			return err
		}

		if err := a.writeLocalCredential(totpFile, nil); err != nil {
			return err
		}

		if err := os.Remove(filepath.Join(a.dir, loginLimitsFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	return datafile.Write(filepath.Join(a.dir, passkeyFile), next)
}

func passkeyRP(origin string) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(origin)
	if err != nil || origin == "" || u.Hostname() == "" {
		return nil, ErrPasskeyOrigin
	}

	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return nil, ErrPasskeyOrigin
	}

	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyTTL}

	return webauthn.New(&webauthn.Config{
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
		RPID:     u.Hostname(), RPDisplayName: "Netaro", RPOrigins: []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
		},
	})
}

func validatePasskey(origin string, ceremony webauthn.SessionData, state passkeyState, raw []byte) (passkeyState, error) {
	rp, err := passkeyRP(origin)
	if err != nil {
		return state, err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil || parsed.Response.CollectedClientData.CrossOrigin {
		return state, ErrPasskeyInvalid
	}

	key, err := rp.ValidateLogin(state, ceremony, parsed)
	if err != nil || !key.Flags.UserVerified || key.Authenticator.CloneWarning && !key.Flags.BackupEligible {
		return state, ErrPasskeyInvalid
	}

	state.Keys = slices.Clone(state.Keys)
	for i, saved := range state.Keys {
		if bytes.Equal(saved.Credential.ID, key.ID) {
			now := time.Now().UTC()
			state.Keys[i].Credential, state.Keys[i].Used = *key, &now

			break
		}
	}

	return state, nil
}
