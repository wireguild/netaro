package auth

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestPasskeyOptInAndRecovery(t *testing.T) {
	for _, backend := range []string{"local", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			const origin = "https://panel.example.test"
			const password = "test administrator password"
			dir := t.TempDir()
			open := func() (*Service, error) { return Open(dir, password) }
			if backend == "sqlite" {
				db, err := store.Open(dir + "/state.db")
				if err != nil {
					t.Fatal(err)
				}
				defer cleanup.Close(db)
				open = func() (*Service, error) { return OpenSQLite(ctx, db, password) }
			}
			service, err := open()
			if err != nil {
				t.Fatal(err)
			}
			browser := authtest.New(t)
			request := LoginRequest{Remote: "127.0.0.1:1234", Password: password, Key: browser.PublicKey()}
			scope := base64.RawURLEncoding.EncodeToString(request.Key)
			authenticator := authtest.NewAuthenticator(t)
			if backend == "local" {
				authenticator.BackupEligible()
			}
			if state, err := service.PasskeyStatus(ctx); err != nil || state.Mode != PasskeysOff {
				t.Fatalf("initial mode: %+v %v", state, err)
			}
			if _, err := service.BeginPasskeyAssertion(ctx, origin, scope, true); !errors.Is(err, ErrPasskeyOrigin) {
				t.Fatalf("disabled passkey login: %v", err)
			}
			normal, err := service.Login(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			registration, err := service.BeginRegistration(ctx, origin, normal.Session, "Fixture key", request, "")
			if err != nil {
				t.Fatal(err)
			}
			raw := authenticator.Register(t, registration.Options, origin)
			if err := service.FinishRegistration(ctx, origin, normal.Session, registration.ID, raw); err != nil {
				t.Fatal(err)
			}
			if err := service.FinishRegistration(ctx, origin, normal.Session, registration.ID, raw); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("registration replay: %v", err)
			}
			state, err := service.PasskeyStatus(ctx)
			if err != nil || state.Mode != PasskeysOptional || len(state.Keys) != 1 {
				t.Fatalf("enabled mode: %+v %v", state, err)
			}
			confirmation := func(target string) (PasskeyOptions, []byte) {
				t.Helper()
				options, err := service.BeginPasskeyAssertion(ctx, origin, target, false)
				if err != nil {
					t.Fatal(err)
				}
				return options, authenticator.Assert(t, options.Options, origin, true)
			}
			options, assertion := confirmation("activate")
			if _, err := service.ConfirmPasskey(ctx, origin, normal.Session, "changed", options.ID, assertion); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("confirmation accepted for changed parameters: %v", err)
			}
			generation, err := service.ConfirmPasskey(ctx, origin, normal.Session, "activate", options.ID, assertion)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.ConfirmPasskey(ctx, origin, normal.Session, "activate", options.ID, assertion); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("confirmation replay: %v", err)
			}
			if err := service.ChangePasskeys(ctx, normal.Session, generation, PasskeysRequired, ""); !errors.Is(err, ErrPasskeyPolicy) {
				t.Fatalf("enabled only mode before verified login: %v", err)
			}
			loginOptions := func() PasskeyOptions {
				t.Helper()
				options, err := service.BeginPasskeyAssertion(ctx, origin, scope, true)
				if err != nil {
					t.Fatal(err)
				}
				return options
			}
			options = loginOptions()
			if _, err := service.LoginPasskey(ctx, origin, options.ID, authenticator.Assert(t, options.Options, "https://other.example.test", true), request); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("wrong origin: %v", err)
			}
			options = loginOptions()
			if _, err := service.LoginPasskey(ctx, origin, options.ID, authenticator.Assert(t, options.Options, origin, false), request); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("no user verification: %v", err)
			}
			options = loginOptions()
			challenge, err := service.openPasskeyLogin(options.ID)
			if err != nil {
				t.Fatal(err)
			}
			challenge.Expires = time.Now().Add(-time.Minute)
			options.ID, err = service.sealPasskeyLogin(challenge)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.LoginPasskey(ctx, origin, options.ID, authenticator.Assert(t, options.Options, origin, true), request); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("expired challenge: %v", err)
			}
			options = loginOptions()
			assertion = authenticator.Assert(t, options.Options, origin, true)
			signedIn, err := service.LoginPasskey(ctx, origin, options.ID, assertion, request)
			if err != nil || !service.Authorized(signedIn) {
				t.Fatalf("passkey login: %v", err)
			}
			if _, err := service.LoginPasskey(ctx, origin, options.ID, assertion, request); !errors.Is(err, ErrPasskeyInvalid) {
				t.Fatalf("replayed a successful passkey login: %v", err)
			}

			options, assertion = confirmation("activate")
			generation, err = service.ConfirmPasskey(ctx, origin, signedIn, "activate", options.ID, assertion)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.ChangePasskeys(ctx, signedIn, generation, PasskeysRequired, ""); err != nil {
				t.Fatal(err)
			}
			service, err = open()
			if err != nil || service.Authorized(normal.Session) || service.Authorized(signedIn) {
				t.Fatalf("previous sessions remained after the policy change: %v", err)
			}
			if _, err := service.Login(ctx, request); !errors.Is(err, ErrPasskeyRequired) {
				t.Fatalf("password accepted in passkey-only mode: %v", err)
			}
			options = loginOptions()
			signedIn, err = service.LoginPasskey(ctx, origin, options.ID, authenticator.Assert(t, options.Options, origin, true), request)
			if err != nil {
				t.Fatal(err)
			}

			const recovered = "local recovered password"
			if err := service.ResetPasskeys(ctx, recovered); err != nil {
				t.Fatal(err)
			}
			if service.Authorized(signedIn) {
				t.Fatal("console recovery retained an active session")
			}
			if _, err := service.Login(ctx, request); !errors.Is(err, ErrWrongPassword) {
				t.Fatalf("previous password accepted on recovery: %v", err)
			}
			request.Password = recovered
			if _, err := service.Login(ctx, request); err != nil {
				t.Fatalf("recovered account cannot sign in: %v", err)
			}
		})
	}
}
