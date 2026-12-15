package cluster

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/auth"
	"github.com/wireguild/netaro/internal/auth/authtest"
	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/store"
)

func TestPasskeyConfirmationAndPromotion(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const password = "cluster passkey fixture password"
	const origin = "https://panel.example.test"
	key, err := InitMaster(ctx, db, password)
	if err != nil {
		t.Fatal(err)
	}
	master, err := OpenMaster(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	browser, authenticator := authtest.New(t), authtest.NewAuthenticator(t)
	request := auth.LoginRequest{Remote: "192.0.2.1:1234", Password: password, Key: browser.PublicKey()}
	login, err := master.auth.Login(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	options, err := master.auth.BeginRegistration(ctx, origin, login.Session, "Fixture", request, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := master.auth.FinishRegistration(ctx, origin, login.Session, options.ID, authenticator.Register(t, options.Options, origin)); err != nil {
		t.Fatal(err)
	}
	handler := master.Handler()
	invite := func(body, proof string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/cluster/invitations", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if proof != "" {
			r.Header.Set("X-Netaro-Webauthn", proof)
		}
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: login.Session})
		w := browser.Serve(t, handler, r)
		if w.Code != status {
			t.Fatalf("invite status %d, want %d: %s", w.Code, status, w.Body)
		}
		return w
	}
	initial := invite(`{"name":"original"}`, "", http.StatusPreconditionRequired)
	if err := json.Unmarshal(initial.Body.Bytes(), &options); err != nil {
		t.Fatal(err)
	}
	assertion := authenticator.Assert(t, options.Options, origin, true)
	proof := options.ID + "." + base64.RawURLEncoding.EncodeToString(assertion)
	invite(`{"name":"changed"}`, proof, http.StatusForbidden)
	before := time.Now()
	created := invite(`{"name":"original"}`, proof, http.StatusCreated)
	after := time.Now()
	var invitationReply struct {
		Link      string `json:"invitationLink"`
		ExpiresIn int    `json:"expiresIn"`
		Code      string `json:"invitation"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &invitationReply); err != nil || invitationReply.ExpiresIn != 600 {
		t.Fatalf("invitation lifetime = %d seconds, want 600: %v", invitationReply.ExpiresIn, err)
	}
	if invitationReply.Link != origin+"/#join="+invitationReply.Code || len(invitationReply.Code) != 64 {
		t.Fatal("invalid invitation link")
	}
	invite(`{"name":"original"}`, proof, http.StatusForbidden)
	control, err := readControl(ctx, db)
	if err != nil || len(control.Invites) != 1 {
		t.Fatalf("only the confirmed invitation should exist: %v, %v", control.Invites, err)
	}

	expires := control.Invites[tokenDigest(invitationReply.Code)].Expires
	if expires.Before(before.Add(10*time.Minute)) || expires.After(after.Add(10*time.Minute)) {
		t.Fatalf("unexpected stored invitation deadline: %v", expires)
	}
	stale, err := master.replica(ctx, control)
	if err != nil {
		t.Fatal(err)
	}
	final, err := master.Fence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name, password string
		replica        *Replica
		mode           string
	}{
		{"planned", "", final, auth.PasskeysOptional},
		{"emergency", "emergency new passkey password", stale, auth.PasskeysOff},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := t.Context()
			nextDB, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(nextDB)
			node, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Write(ctx, nextDB, roleDocument, RoleSlave); err != nil {
				t.Fatal(err)
			}
			if err := store.Write(ctx, nextDB, nodeDocument, nodeState{Cluster: control.ID, Epoch: control.Epoch, Key: node.Bytes()}); err != nil {
				t.Fatal(err)
			}
			if err := Promote(ctx, nextDB, *scenario.replica, key, scenario.password); err != nil {
				t.Fatal(err)
			}
			next, err := OpenMaster(ctx, nextDB)
			if err != nil {
				t.Fatal(err)
			}
			state, err := next.auth.PasskeyStatus(ctx)
			if err != nil || state.Mode != scenario.mode || next.auth.Authorized(login.Session) {
				t.Fatalf("unexpected authentication after promotion: %+v, %v", state, err)
			}
			if scenario.mode == auth.PasskeysOptional {
				scope := base64.RawURLEncoding.EncodeToString(request.Key)
				options, err := next.auth.BeginPasskeyAssertion(ctx, origin, scope, true)
				if err != nil {
					t.Fatal(err)
				}
				token, err := next.auth.LoginPasskey(ctx, origin, options.ID, authenticator.Assert(t, options.Options, origin, true), request)
				if err != nil || !next.auth.Authorized(token) {
					t.Fatalf("passkey could not sign in after planned promotion: %v", err)
				}
			}
		})
	}
}
