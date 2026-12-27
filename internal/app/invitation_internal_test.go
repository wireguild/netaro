package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/master"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestInvitationDocument(t *testing.T) {
	dir := t.TempDir()
	if err := nodestore.Init(dir, nodestore.RoleMaster, nodestore.Invitation{}); err != nil {
		t.Fatal(err)
	}
	store, err := nodestore.Open(dir, nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	invite, err := (&master.Master{Store: store}).Invite()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(invite)
	if err != nil {
		t.Fatal(err)
	}
	exact := string(raw) + strings.Repeat(" ", maxInvitationBytes-len(raw))
	got, err := readInvitation(t.Context(), strings.NewReader(exact))
	if err != nil || got.Token != invite.Token || got.ID != invite.ID || got.Epoch != 1 || !bytes.Equal(got.Server, invite.Server) {
		t.Fatal("invitation round trip failed", err)
	}
	for _, s := range []string{"null", exact + " ", string(raw) + "{}", `{"test-only-token":true}`, `{"Epoch":"test-only-token"}`} {
		got, err := readInvitation(t.Context(), strings.NewReader(s))
		if err == nil || strings.Contains(err.Error(), "test-only-token") || strings.Contains(err.Error(), invite.Token) || got.Token != "" {
			t.Error("expected sanitized validation error")
		}
	}
}

func TestInviteCanceledAfterDispatch(t *testing.T) {
	for _, cmd := range []string{syncwire.CommandInvite, cmdInviteLocal} {
		t.Run(cmd, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := nodestore.InitMaster(dir); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := runCommand(ctx, []string{cmd, dir}); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
		})
	}
}
