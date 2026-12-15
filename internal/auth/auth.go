// Package auth owns credentials, login limits and panel sessions.
package auth

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

// SessionTTL sets the lifetime of a panel session.
const SessionTTL = 4 * time.Hour

// Document names are shared with cluster recovery.
const (
	documentPrefix   = "auth/"
	PasswordDocument = documentPrefix + passwordFile
	TOTPDocument     = documentPrefix + totpFile
)

const (
	passwordFile     = "panel_password.json"
	minPasswordRunes = 10
	maxPasswordRunes = 128

	authAttemptWindow      = 10 * time.Minute
	maxCodeAttempts        = 10
	maxLoginAttempts       = 8
	maxSubnetLoginAttempts = 32
)

const (
	totpLastStepKey   = "last_step"
	totpFile          = "totp.json"
	totpSetupTTL      = 30 * time.Minute
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpModulus       = 1_000_000 // 10 to the power of totpDigits.
)

// Authentication failures reported by the panel.
var (
	ErrCodeRequired       = errors.New("second factor required")
	ErrCodeLocked         = errors.New("too many second-factor attempts")
	ErrLoginLocked        = errors.New("too many login attempts")
	ErrWrongPassword      = errors.New("wrong password")
	ErrWrongCode          = errors.New("wrong second-factor code")
	ErrUnauthorized       = errors.New("session is invalid")
	ErrPasswordLength     = errors.New("invalid password length")
	ErrPasswordUnchanged  = errors.New("password is unchanged")
	ErrTOTPAlreadyEnabled = errors.New("TOTP is already enabled")
	ErrTOTPExpired        = errors.New("TOTP enrollment expired")
)

// Action identifies a change to administrator credentials.
type Action uint8

// Actions accepted by [Service.Change].
const (
	Logout Action = iota
	ChangePassword
	SetupTOTP
	EnableTOTP
	DisableTOTP
)

// Service manages credentials, login limits and sessions.
type Service struct {
	access          accessState
	OnSecurityEvent func(SecurityEvent)
	auditMu         sync.Mutex
	mu              sync.Mutex
	dir             string
	db              *sql.DB
	initial         atomic.Pointer[string]
	guard           CredentialGuard
	pending         string
	pendingAt       time.Time
	pendingSession  string
	localKey        []byte
	localSnapshot   atomic.Pointer[localSessionSnapshot]
	proofs          proofState
	passkeyPending  map[string]passkeyExchange
	passkeyLogins   map[string]time.Time
}

// ChangeRequest supplies credentials and settings for an account change.
type ChangeRequest struct {
	Session, Remote, Host              string
	CurrentPassword, NewPassword, Code string
}

// ChangeResult reports the outcome of an account change.
type ChangeResult struct {
	Session, Secret, URI string
	SetSession           bool
}

// LoginRequest contains the credentials and browser details for a login attempt.
type LoginRequest struct {
	Remote, UserAgent, Password, Code string
	Key                               ed25519.PublicKey
}

// LoginResult describes the outcome of a login attempt.
type LoginResult struct {
	Session  string
	UsedTOTP bool
}

// Status describes the configured authentication methods.
type Status struct {
	TOTPEnabled, CustomPassword bool
}

// Open initializes the authentication service for dir.
func Open(dir, password string) (*Service, error) {
	initial, err := initialPassword(dir, password)
	if err != nil {
		return nil, err
	}

	key, err := readSecret(dir, "local-sessions.key", func() string { return data.Token(32) })
	if err != nil {
		return nil, err
	}

	a := &Service{dir: dir, localKey: []byte(key), proofs: newProofState()}
	a.initial.Store(&initial)

	if err := a.refreshLocalGeneration(context.Background(), initial); err != nil {
		return nil, err
	}

	return a, a.initAccess()
}

// Status returns the current authentication settings.
func (a *Service) Status() (Status, error) {
	totp, totpErr := a.read(totpFile)
	password, passwordErr := a.read(passwordFile)

	return Status{TOTPEnabled: totp != nil, CustomPassword: password != nil}, errors.Join(totpErr, passwordErr)
}

// ResolveInitialPassword resolves the password for initial setup.
func (a *Service) ResolveInitialPassword(password string) (string, error) {
	return initialPassword(a.dir, password)
}

// SetInitialPassword sets the password during initial setup.
func (a *Service) SetInitialPassword(ctx context.Context, password string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if password == *a.initial.Load() {
		return nil
	}

	if a.db == nil {
		if err := a.refreshLocalGeneration(ctx, password); err != nil {
			return err
		}
	}

	a.initial.Store(&password)

	return nil
}

// Login checks a login attempt and returns its outcome.
func (a *Service) Login(ctx context.Context, request LoginRequest) (LoginResult, error) {
	if len(request.Key) != ed25519.PublicKeySize {
		return LoginResult{}, ErrUnauthorized
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := a.PasskeyStatus(ctx)
	if err != nil {
		return LoginResult{}, err
	}

	if state.Mode == PasskeysRequired {
		return LoginResult{}, ErrPasskeyRequired
	}

	credentials, totp, update, err := a.verifyLoginCredentials(ctx, request)
	if err != nil {
		return LoginResult{}, err
	}

	if a.Access().RequireTOTP && update.name == "" {
		return LoginResult{}, ErrCodeRequired
	}

	session, err := a.commitSession(ctx, credentials, totp, "", request.Key, newSessionClient(request.Remote, request.UserAgent), update)
	if err == nil {
		a.Audit(SecurityEvent{Kind: "panel_login", IP: request.Remote})
	}

	return LoginResult{Session: session, UsedTOTP: update.name != ""}, err
}

// Change applies an authenticated change to the administrator account.
func (a *Service) Change(ctx context.Context, action Action, request ChangeRequest) (ChangeResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.totpRequired(action) {
		return ChangeResult{}, ErrUnauthorized
	}

	if action == Logout {
		return a.logout(ctx, request)
	}

	if !a.Authorized(request.Session) {
		return ChangeResult{}, ErrUnauthorized
	}

	if err := a.checkLimits(ctx, request.Remote, action == DisableTOTP); err != nil {
		return ChangeResult{}, err
	}

	password, err := a.read(passwordFile)
	if err != nil {
		return ChangeResult{}, err
	}

	totp, err := a.read(totpFile)
	if err != nil {
		return ChangeResult{}, err
	}

	if action == ChangePassword || action == EnableTOTP {
		match, err := a.checkPassword(ctx, request.CurrentPassword, password)
		if err != nil {
			return ChangeResult{}, err
		}

		if !match {
			return ChangeResult{}, a.failAuth(ctx, request.Remote, false, ErrWrongPassword)
		}
	}

	var update credentialChange

	switch action {
	case ChangePassword:
		n := request.NewPassword
		if !validPasswordLength(n) {
			return ChangeResult{}, ErrPasswordLength
		}

		same, err := a.checkPassword(ctx, n, password)
		if err != nil {
			return ChangeResult{}, err
		}

		if same {
			return ChangeResult{}, ErrPasswordUnchanged
		}

		record, err := newPasswordRecord(ctx, n)
		if err != nil {
			return ChangeResult{}, err
		}

		record["set_at"] = data.Now()
		update = credentialChange{name: passwordFile, value: record, revokeAll: true}
	case SetupTOTP:
		if totp != nil {
			return ChangeResult{}, ErrTOTPAlreadyEnabled
		}

		a.pending, a.pendingAt, a.pendingSession = base32Raw().EncodeToString(data.Random(20)), time.Now(), sessionDigest(request.Session)

		name := "Netaro"
		if request.Host != "" {
			name += ":" + request.Host
		}

		return ChangeResult{Secret: a.pending, URI: "otpauth://totp/" + url.PathEscape(name) + "?secret=" + a.pending + "&issuer=Netaro&digits=" + strconv.Itoa(totpDigits) + "&period=" + strconv.Itoa(totpPeriodSeconds)}, nil
	case EnableTOTP:
		if a.pending == "" || sessionDigest(request.Session) != a.pendingSession || time.Since(a.pendingAt) > totpSetupTTL || totp != nil {
			return ChangeResult{}, ErrTOTPExpired
		}

		if err := a.checkLimits(ctx, request.Remote, true); err != nil {
			return ChangeResult{}, err
		}

		step, ok := matchCode(a.pending, request.Code, -1)
		if !ok {
			return ChangeResult{}, a.failAuth(ctx, request.Remote, true, ErrWrongCode)
		}

		update = credentialChange{name: totpFile, value: data.Object{"secret": a.pending, "since": data.Now(), totpLastStepKey: step}, revokeAll: true}
	case DisableTOTP:
		if totp == nil {
			return ChangeResult{}, nil
		}

		lastStep, _ := credentialInt(totp[totpLastStepKey])
		if _, ok := matchCode(data.String(totp["secret"]), request.Code, lastStep); !ok {
			return ChangeResult{}, a.failAuth(ctx, request.Remote, true, ErrWrongCode)
		}

		update = credentialChange{name: totpFile, revokeAll: true}
	default:
		return ChangeResult{}, errors.New("unknown authentication action")
	}

	session, err := a.commitSession(ctx, password, totp, request.Session, nil, sessionClient{}, update)
	if err != nil {
		return ChangeResult{}, err
	}

	a.pending, a.pendingSession = "", ""
	kind := map[Action]string{ChangePassword: "password", EnableTOTP: "totp_on", DisableTOTP: "totp_off"}[action]
	a.Audit(SecurityEvent{Kind: kind, IP: request.Remote})

	return ChangeResult{Session: session, SetSession: true}, nil
}

func (a *Service) totpRequired(action Action) bool {
	return action == DisableTOTP && a.Access().RequireTOTP
}

func initialPassword(dir, password string) (string, error) {
	if password != "" {
		return password, nil
	}

	return readSecret(dir, "panel_password", func() string {
		return base64.RawURLEncoding.EncodeToString(data.Random(12))
	})
}

func (a *Service) verifyLoginCredentials(ctx context.Context, request LoginRequest) (data.Object, data.Object, credentialChange, error) {
	if err := a.checkLimits(ctx, request.Remote, false); err != nil {
		return nil, nil, credentialChange{}, err
	}

	credentials, err := a.read(passwordFile)
	if err != nil {
		return nil, nil, credentialChange{}, err
	}

	match, err := a.checkPassword(ctx, request.Password, credentials)
	if err != nil {
		return nil, nil, credentialChange{}, err
	}

	if !match {
		return nil, nil, credentialChange{}, a.failAuth(ctx, request.Remote, false, ErrWrongPassword)
	}

	totp, err := a.read(totpFile)
	if err != nil {
		return nil, nil, credentialChange{}, err
	}

	var update credentialChange

	if secret := data.String(totp["secret"]); secret != "" {
		if strings.TrimSpace(request.Code) == "" {
			return nil, nil, credentialChange{}, ErrCodeRequired
		}

		if err := a.checkLimits(ctx, request.Remote, true); err != nil {
			return nil, nil, credentialChange{}, err
		}

		lastStep, _ := credentialInt(totp[totpLastStepKey])

		step, ok := matchCode(secret, request.Code, lastStep)
		if !ok {
			return nil, nil, credentialChange{}, a.failAuth(ctx, request.Remote, true, ErrWrongCode)
		}

		next := maps.Clone(totp)
		next[totpLastStepKey] = step
		update = credentialChange{name: totpFile, value: next}
	}

	return credentials, totp, update, nil
}

func ipKeys(remote string) []string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}

	ip, err := netip.ParseAddr(host)
	if err == nil {
		ip = ip.Unmap().WithZone("")
		if ip.Is6() {
			return []string{netip.PrefixFrom(ip, 64).Masked().String(), netip.PrefixFrom(ip, 48).Masked().String()}
		}

		host = ip.String()
	}

	return []string{host}
}

func recent(attempts []time.Time, now time.Time) []time.Time {
	for len(attempts) > 0 && now.Sub(attempts[0]) >= authAttemptWindow {
		attempts = attempts[1:]
	}

	return attempts
}

func validPasswordLength(password string) bool {
	size := len([]rune(password))
	return size >= minPasswordRunes && size <= maxPasswordRunes && !strings.ContainsRune(password, 0)
}

func base32Raw() *base32.Encoding { return base32.StdEncoding.WithPadding(base32.NoPadding) }

func (a *Service) logout(ctx context.Context, request ChangeRequest) (ChangeResult, error) {
	err := a.revokeSession(ctx, request.Session)
	if err == nil {
		a.Audit(SecurityEvent{Kind: "logout", IP: request.Remote})
	}

	return ChangeResult{SetSession: true}, err
}
