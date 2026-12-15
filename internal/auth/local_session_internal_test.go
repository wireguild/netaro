package auth

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalSnapshotTracksFileContents(t *testing.T) {
	a := &Service{dir: t.TempDir()}
	for _, id := range []string{"a", "b"} {
		if err := a.writeLocalSessions(localSessionState{Tokens: map[string]localSession{id: {}}}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			st, err := a.decodeLocalSessions(true)
			if _, ok := st.Tokens[id]; err != nil || !ok || len(st.Tokens) != 1 {
				t.Fatalf("expected only %s, got %v, %v", id, st, err)
			}
			writable, err := a.readLocalSessions()
			if err != nil {
				t.Fatal(err)
			}
			delete(writable.Tokens, id)
		}
	}
	path := filepath.Join(a.dir, "bound-sessions.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.decodeLocalSessions(true); err == nil {
		t.Fatal("invalid file accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if st, err := a.decodeLocalSessions(true); err != nil || len(st.Tokens) != 0 {
		t.Fatal("old sessions returned after removal")
	}
}

func BenchmarkLocalSessionLookup(b *testing.B) {
	a := &Service{dir: b.TempDir()}
	st := localSessionState{Tokens: make(map[string]localSession)}
	for i := range 16 {
		st.Tokens[fmt.Sprintf("%064x", i)] = localSession{Key: make([]byte, 32)}
	}
	if err := a.writeLocalSessions(st); err != nil {
		b.Fatal(err)
	}
	for _, shared := range []bool{false, true} {
		b.Run(fmt.Sprintf("readOnly-%t", shared), func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					got, err := a.decodeLocalSessions(shared)
					if err != nil || len(got.Tokens) != 16 {
						b.Error("invalid session snapshot")
						return
					}
				}
			})
		})
	}
}

func TestLocalSnapshotRequiresExactFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	for _, size := range []int{4095, 4096, 4097, maxCachedSessionBytes} {
		raw := bytes.Repeat([]byte(" "), size)
		snapshot := localSessionSnapshot{raw: raw}
		for _, content := range [][]byte{raw, raw[:size-1], append(bytes.Clone(raw), ' '), append(bytes.Clone(raw[:size-1]), 'x')} {
			if err := os.WriteFile(path, content, 0600); err != nil {
				t.Fatal(err)
			}
			if match, err := snapshot.matchesFile(path); err != nil || match != bytes.Equal(content, raw) {
				t.Fatalf("cached %d bytes, file %d bytes: match=%t err=%v", size, len(content), match, err)
			}
		}
	}
}
