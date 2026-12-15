package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestCanceledPasswordVerificationDoesNotRecordFailure(t *testing.T) {
	const password = "fixture cancellation password"
	a, err := Open(t.TempDir(), password)
	if err != nil {
		t.Fatal(err)
	}
	record, err := newPasswordRecord(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeLocalCredential(passwordFile, record); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err := a.Login(ctx, LoginRequest{Remote: "127.0.0.1:1234", Password: password, Key: authtest.New(t).PublicKey()})
	if !errors.Is(err, context.Canceled) || result.Session != "" {
		t.Errorf("canceled login returned error %v and session present %v", err, result.Session != "")
	}
	limits, err := a.limits(t.Context())
	if err != nil || len(limits.Password) != 0 {
		t.Errorf("canceled login recorded %d failures, read error %v", len(limits.Password), err)
	}
}

func TestSQLiteCredentialsPersist(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "auth.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "fixture-test-password"
	const remote = "127.0.0.1:1234"
	auth, err := OpenSQLite(t.Context(), db, password)
	if err != nil {
		t.Fatal(err)
	}
	record, err := auth.read(passwordFile)
	if err != nil || record["algorithm"] != passwordAlgorithm {
		t.Fatalf("new SQLite credentials did not use Argon2id: %v", err)
	}
	if _, err := auth.Login(t.Context(), LoginRequest{Remote: remote, Password: "incorrect test password", Key: authtest.New(t).PublicKey()}); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password returned %v", err)
	}
	auth, err = OpenSQLite(t.Context(), db, "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := auth.Login(t.Context(), LoginRequest{Remote: remote, Password: password, Key: authtest.New(t).PublicKey()})
	if err != nil || !auth.Authorized(result.Session) {
		t.Fatalf("could not authenticate after reopening SQLite: %v", err)
	}
}

func TestSessionsCannotReturnAfterLogoutOrTOTPChanges(t *testing.T) {
	ctx := t.Context()
	for _, sqlite := range []bool{false, true} {
		t.Run(fmt.Sprintf("sqlite=%t", sqlite), func(t *testing.T) {
			const password = "fixture test password"
			const remote = "192.0.2.1:1234"
			dir := t.TempDir()
			open := func() (*Service, error) { return Open(dir, password) }
			if sqlite {
				db, err := store.Open(filepath.Join(dir, "auth.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = db.Close() })
				open = func() (*Service, error) { return OpenSQLite(ctx, db, password) }
			}
			svc, err := open()
			if err != nil {
				t.Fatal(err)
			}
			previous, err := svc.Login(ctx, LoginRequest{Remote: remote, Password: password, Key: authtest.New(t).PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			current, err := svc.Login(ctx, LoginRequest{Remote: remote, Password: password, Key: authtest.New(t).PublicKey()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := svc.Change(ctx, Logout, ChangeRequest{Session: previous.Session}); err != nil {
				t.Fatal(err)
			}
			if svc.Authorized(previous.Session) || !svc.Authorized(current.Session) {
				t.Fatal("logout failed to revoke precisely the selected session")
			}
			svc, err = open()
			if err != nil || svc.Authorized(previous.Session) || !svc.Authorized(current.Session) {
				t.Fatalf("restart changed session revocation: %v", err)
			}
			request := ChangeRequest{Session: current.Session, Remote: remote, CurrentPassword: password}
			setup, err := svc.Change(ctx, SetupTOTP, request)
			if err != nil {
				t.Fatal(err)
			}
			step := time.Now().Unix() / totpPeriodSeconds
			request.Code = testTOTP(setup.Secret, step)
			enabled, err := svc.Change(ctx, EnableTOTP, request)
			if err != nil {
				t.Fatal(err)
			}
			request.Session, request.Code = enabled.Session, testTOTP(setup.Secret, step+1)
			disabled, err := svc.Change(ctx, DisableTOTP, request)
			if err != nil {
				t.Fatal(err)
			}
			if svc.Authorized(previous.Session) || svc.Authorized(current.Session) || svc.Authorized(enabled.Session) || !svc.Authorized(disabled.Session) {
				t.Fatal("changing TOTP did not permanently revoke all prior sessions")
			}
		})
	}
}

func TestLoginLimitsPersistAcrossReopen(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "auth.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	service, err := OpenSQLite(ctx, db, "fixture password")
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxGlobalLoginFailures {
		remote := fmt.Sprintf("192.0.2.%d:1234", i+1)
		if err := service.failAuth(ctx, remote, false, ErrWrongPassword); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("record failure: %v", err)
		}
	}
	reopened, err := OpenSQLite(ctx, db, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.checkLimits(ctx, "192.0.2.200:1234", false); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("global limit after restart = %v", err)
	}
}

func testTOTP(secret string, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, totpKey(secret))
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%totpModulus)
}
