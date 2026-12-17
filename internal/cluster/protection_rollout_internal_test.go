package cluster

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/store"

	"github.com/wireguild/netaro/internal/protection"
)

func TestProtectionQueue(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	targets := []rolloutTarget{{"east", "a"}, {"west", "a"}}
	policy := protection.Policy{Enabled: true, Isolate: true}
	for _, outcome := range []string{"done", "rollback", "changed", "unknown", "stopped", "stale", "replaced", "unchangedRevision"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			q := protectionQueue{db: db}
			var events []string
			var trial *protection.Policy
			got := q.run(ctx, rolloutRecord{Request: rolloutRequest{Targets: targets}}, policy, 0, func(_ context.Context, target rolloutTarget, next *protection.Policy) protectionSnapshot {
				old := protection.Policy{Enabled: true, Profiles: map[string]string{"client": target.Base}, DenyPanel: []string{"192.0.2.1"}}
				if next != nil {
					events = append(events, "preview "+target.Base)
					if !next.Isolate || next.Profiles["client"] != target.Base || !slices.Equal(next.DenyPanel, old.DenyPanel) {
						t.Fatal("incorrect gateway policy")
					}
					trial = next
					if outcome == "stopped" {
						cancel()
					}
					return protectionSnapshot{Trial: trial, Token: "token", Remaining: 120}
				}
				if trial == nil {
					events = append(events, "read "+target.Base)
					if outcome == "stale" {
						return protectionSnapshot{Policy: &old, Revision: "other"}
					}
					return protectionSnapshot{Policy: &old, Revision: "a"}
				}
				events = append(events, "verify "+target.Base)
				current := trial
				trial = nil
				switch outcome {
				case "rollback":
					return protectionSnapshot{Policy: &old, Revision: "a"}
				case "unknown":
					return protectionSnapshot{}
				case "replaced":
					return protectionSnapshot{Trial: current, Token: "other"}
				case "changed":
					return protectionSnapshot{Policy: &protection.Policy{}, Revision: "b"}
				case "unchangedRevision":
					return protectionSnapshot{Policy: current, Revision: "a"}
				}
				return protectionSnapshot{Policy: current, Revision: "b"}
			})
			want := outcome
			expected := []string{"read east", "preview east", "verify east"}
			switch outcome {
			case "done":
				expected = append(expected, "read west", "preview west", "verify west")
			case "stopped":
				expected = expected[:2]
			case "stale":
				expected = expected[:1]
				want = "changed"
			case "replaced", "unchangedRevision":
				want = "changed"
			}
			if got != want || !slices.Equal(events, expected) {
				t.Fatalf("got %s %v, want %s %v", got, events, want, expected)
			}
		})
	}
}

// Simulate process loss after a preview, reopening SQLite without running any
// cleanup on the old worker. The agent can confirm or expire while offline.
func TestProtectionQueueRestart(t *testing.T) {
	for _, scenario := range []string{"trial", "confirmed", "expired", "foreign", "lost-reply", "legacy", "second"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			old := &protection.Policy{Enabled: true}
			next := &protection.Policy{Enabled: true, Isolate: true}
			targets := []rolloutTarget{{"east", "a"}, {"west", "b"}}
			r := rolloutRecord{Request: rolloutRequest{Targets: targets}, Status: rolloutStatus{ID: "run", Phase: "starting", Gateways: []string{"east", "west"}}, Deadline: time.Now().Add(time.Minute)}
			if scenario == "second" {
				r.Status.Index = 1
			}
			first := targets[r.Status.Index]
			q := protectionQueue{db: db}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			q.run(ctx, r, *next, 0, func(_ context.Context, target rolloutTarget, p *protection.Policy) protectionSnapshot {
				calls++
				if target != first {
					t.Fatal("advanced without confirmation")
				}
				if calls == 1 && p == nil {
					return protectionSnapshot{Policy: old, Revision: first.Revision}
				}
				if calls == 2 && p != nil {
					if scenario == "lost-reply" || scenario == "legacy" {
						cancel()
					}
					return protectionSnapshot{Trial: p, Token: "unique-trial", Remaining: 120}
				}
				cancel()
				return protectionSnapshot{}
			})
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			saved, err := store.Read[rolloutRecord](t.Context(), reopened, rolloutDocument)
			if err != nil || saved.Status.Index != r.Status.Index || saved.Status.ID != "run" || !saved.Deadline.Equal(r.Deadline) || saved.Desired == "" {
				t.Fatalf("checkpoint missing: %v", err)
			}
			if scenario != "lost-reply" && scenario != "legacy" && saved.TrialDigest != tokenDigest("unique-trial") {
				t.Fatal("missing trial fingerprint")
			}
			restored := protectionQueue{db: reopened, current: saved.Status}
			var previews []string
			reads := 0
			got := restored.run(t.Context(), saved, *next, 0, func(_ context.Context, target rolloutTarget, p *protection.Policy) protectionSnapshot {
				if p != nil {
					previews = append(previews, target.Base)
					return protectionSnapshot{Trial: p, Token: "west-trial"}
				}
				reads++
				if reads > 6 {
					t.Fatal("loop")
				}
				if target != first && len(previews) == 0 {
					return protectionSnapshot{Policy: old, Revision: target.Revision}
				}
				if reads == 1 {
					switch scenario {
					case "expired":
						return protectionSnapshot{Policy: old, Revision: first.Revision}
					case "foreign":
						return protectionSnapshot{Policy: old, Trial: next, Token: "foreign"}
					case "confirmed":
					case "lost-reply":
						return protectionSnapshot{Policy: old, Revision: first.Revision, Trial: next, Token: "unique-trial", Remaining: 43, PreviewReceipt: protection.PreviewReceipt(saved.previewKey(first))}
					default:
						return protectionSnapshot{Policy: old, Trial: next, Token: "unique-trial", Remaining: 43}
					}
				}
				return protectionSnapshot{Policy: next, Revision: "confirmed"}
			})
			want := "done"
			var expected []string
			switch scenario {
			case "expired":
				want = "rollback"
			case "foreign":
				want = "changed"
			case "legacy":
				want = "unknown"
			case "trial", "confirmed", "lost-reply":
				expected = []string{"west"}
			}
			if got != want || !slices.Equal(previews, expected) {
				t.Fatalf("got %s previews %v, want %s %v", got, previews, want, expected)
			}
			if err := restored.finishLocked(got); err != nil {
				t.Fatal(err)
			}
			m := Master{db: reopened}
			if err := m.StartProtectionQueue(t.Context()); err != nil || m.rollout.current.Phase != want || m.rollout.cancel != nil {
				t.Fatalf("terminal job resumed or lost: %v", err)
			}
		})
	}
}

func TestProtectionQueueLostResponses(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, scenario := range []string{"trial", "already-confirmed", "wrong-receipt", "wrong-policy", "wrong-revision", "not-applied", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			r := rolloutRecord{Status: rolloutStatus{ID: "test"}, Session: "initiator", Request: rolloutRequest{Targets: []rolloutTarget{{"east", "a"}, {"west", "b"}}}}
			q := protectionQueue{db: db}
			old := &protection.Policy{Enabled: true}
			next := &protection.Policy{Enabled: true, Isolate: true}
			var events []string
			reads := map[string]int{}
			got := q.run(t.Context(), r, *next, 0, func(_ context.Context, target rolloutTarget, p *protection.Policy) protectionSnapshot {
				if p != nil {
					events = append(events, "send "+target.Base)
					return protectionSnapshot{}
				}
				reads[target.Base]++
				state := protectionSnapshot{Policy: old, Revision: target.Revision}
				if reads[target.Base] == 1 || scenario == "not-applied" {
					return state
				}
				state.PreviewReceipt = protection.PreviewReceipt(r.previewKey(target))
				if reads[target.Base] == 2 && scenario != "already-confirmed" {
					state.Trial, state.Token = next, "trial"
					switch scenario {
					case "wrong-receipt":
						state.PreviewReceipt = "unrelated"
					case "wrong-policy":
						state.Trial = old
					case "wrong-revision":
						state.Revision = "other"
					}
					return state
				}
				if scenario == "rollback" {
					return protectionSnapshot{Policy: old, Revision: target.Revision}
				}
				events = append(events, "confirmed "+target.Base)
				state.Policy, state.Revision = next, "new"
				return state
			})
			want := "changed"
			expected := []string{"send east"}
			switch scenario {
			case "trial", "already-confirmed":
				want = "done"
				expected = append(expected, "confirmed east", "send west", "confirmed west")
			case "rollback":
				want = "rollback"
			case "not-applied":
				want = "unknown"
			}
			if got != want || !slices.Equal(events, expected) {
				t.Fatalf("got %s %v, want %s %v", got, events, want, expected)
			}
		})
	}
}
