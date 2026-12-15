package cluster

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/cleanup"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/store"
)

func TestLegacySyncKeepsReplicaWithinResponseBudget(t *testing.T) {
	if !inlineReplicaFits(maxPayload, maxPayload) {
		t.Fatal("ordinary legacy replica and operation do not fit")
	}
	if inlineReplicaFits(190<<20, maxPayload) || inlineReplicaFits(192<<20, 0) {
		t.Fatal("oversized legacy sync response would be sent")
	}
}

func TestLargeReplicaDownloadRejectsIncompleteBody(t *testing.T) {
	ctx := t.Context()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const cluster = "test-cluster"
	transport := agentCheckpointTransport(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"X-Netaro-Cluster":         {cluster},
				"X-Netaro-Replica-Epoch":   {"1"},
				"X-Netaro-Replica-Version": {"2"},
			},
			ContentLength: (512 << 20) + 1,
			Body:          io.NopCloser(strings.NewReader("truncated replica")),
		}, nil
	})
	agent := &Agent{db: db, http: &http.Client{Transport: transport}}
	offer := replicaOffer{master: "https://master.example.test", cluster: cluster, epoch: 1, version: 2}
	if err := agent.fetchReplica(ctx, offer); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected incomplete body error, got %v", err)
	}
	if revision, err := readReplicaRevision(ctx, db, cluster); err != nil || revision != (replicaRevision{}) {
		t.Fatalf("incomplete copy published revision %+v: %v", revision, err)
	}
}

func TestAgentChecksFirstReplicaBeforeSavingIt(t *testing.T) {
	for _, mode := range []string{"separate", "inline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup.Close(db)
			const cluster = "test-cluster"
			const master = "https://master.example.test"
			if err := store.Write(ctx, db, roleDocument, RoleSlave); err != nil {
				t.Fatal(err)
			}
			if err := store.Write(ctx, db, nodeDocument, nodeState{Master: master, Cluster: cluster, Epoch: 1}); err != nil {
				t.Fatal(err)
			}
			key := data.Random(recoveryKeySize)
			cipher, err := recoveryCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			replica := Replica{Cluster: cluster, Epoch: 1, Version: 2}
			replica.Ciphertext = cipher.Seal(nil, nil, []byte("fixture replica"), replica.associatedData(securityReplicaVersion))
			transport := agentCheckpointTransport(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case "/cluster/v1/sync":
					reply := response{Cluster: cluster, Epoch: 1}
					if mode == "separate" {
						reply.SnapshotVersion = replica.Version
					} else {
						reply.Snapshot = &replica
					}
					w := httptest.NewRecorder()
					writeJSON(w, http.StatusOK, reply)
					return w.Result(), nil
				case "/cluster/v1/replica":
					return &http.Response{
						StatusCode: http.StatusOK,
						Header: http.Header{
							"X-Netaro-Cluster":         {cluster},
							"X-Netaro-Replica-Epoch":   {"1"},
							"X-Netaro-Replica-Version": {"2"},
						},
						ContentLength: int64(len(replica.Ciphertext)),
						Body:          io.NopCloser(bytes.NewReader(replica.Ciphertext)),
					}, nil
				default:
					t.Errorf("unexpected request %s", req.URL.Path)
					return nil, errors.New("unexpected request")
				}
			})
			agent := &Agent{db: db, http: &http.Client{Transport: transport}, recoveryDirs: []string{dir}}
			filename := "copied-export.txt"
			if mode == "inline" {
				filename = "recovery.key"
			}
			write := func(key []byte) {
				t.Helper()
				export := filepath.Join(dir, filename)
				if err := os.WriteFile(export, []byte(base64.RawURLEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			step := func() {
				t.Helper()
				if err := agent.Step(ctx, func(context.Context, Action) Result {
					return Result{Code: http.StatusOK, Body: json.RawMessage(`{}`)}
				}); err != nil {
					t.Fatalf("node sync failed: %v", err)
				}
			}

			write(key)
			if err := CheckRecoveryKeyExports(ctx, db, dir, ""); err != nil {
				t.Fatalf("startup with no replica to check the file against: %v", err)
			}
			step()
			if _, err := LatestReplica(ctx, db); !errors.Is(err, errNoRecoveryReplica) {
				t.Fatalf("replica with matching export was saved or returned an unexpected error: %v", err)
			}
			write(make([]byte, recoveryKeySize))
			step()
			saved, err := LatestReplica(ctx, db)
			if err != nil || !bytes.Equal(saved.Ciphertext, replica.Ciphertext) {
				t.Fatalf("replica with unrelated key file was not saved: %v", err)
			}
		})
	}
}

func TestAgentAppliesOperationsWhileReplicaDownloadIsBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Close(db)
	const cluster = "test-cluster"
	const master = "https://master.example.test"
	if err := store.Write(ctx, db, roleDocument, RoleSlave); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, db, nodeDocument, nodeState{Master: master, Cluster: cluster, Epoch: 1}); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	executed := make(chan struct{})
	done := make(chan error, 1)
	var polls atomic.Int32
	transport := agentCheckpointTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/cluster/v1/replica" {
			close(started)
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		reply := response{Cluster: cluster, Epoch: 1, LongPoll: true, SnapshotVersion: 4}
		switch polls.Add(1) {
		case 1:
		case 2:
			select {
			case <-started:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			reply.Operation = &Operation{
				ID: "job", Version: 4, Action: Action{Method: http.MethodPatch, Path: "v1/system/preferences"},
			}
		default:
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		w := httptest.NewRecorder()
		writeJSON(w, http.StatusOK, reply)
		return w.Result(), nil
	})
	agent := &Agent{db: db, http: &http.Client{Transport: transport}}
	go func() {
		done <- agent.Run(ctx, func(_ context.Context, action Action) Result {
			if action.Endpoint() == "v1/system/preferences" {
				close(executed)
			}
			return Result{Code: http.StatusOK, Body: json.RawMessage(`{}`)}
		}, nil, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-executed:
	case <-ctx.Done():
		t.Fatal("replica download prevented delivery of a queued operation")
	}
}
