package master

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/telegram"
)

func TestBackupDocument(t *testing.T) {
	archive := []byte{0, 1, 2, 255}
	r, e := backupDocument("token", "-123456", bytes.NewReader(archive))
	if e != nil || r.Method != "sendDocument" {
		t.Fatal(e)
	}
	_, params, e := mime.ParseMediaType(r.Type)
	if e != nil {
		t.Fatal(e)
	}
	form, e := multipart.NewReader(bytes.NewReader(r.Body), params["boundary"]).ReadForm(1024)
	if e != nil {
		t.Fatal(e)
	}
	defer form.RemoveAll()
	if form.Value["chat_id"][0] != "-123456" || form.Value["protect_content"][0] != "true" {
		t.Fatal("recipient")
	}
	file, e := form.File["document"][0].Open()
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	raw, e := io.ReadAll(file)
	if e != nil || !bytes.Equal(archive, raw) {
		t.Fatal("archive changed")
	}
	n := testPanel(t)
	saveTestBot(t, n, "-123456")
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/console/backup", nil)
	req.PostForm = url.Values{"chat": {"123456"}}
	rec := httptest.NewRecorder()
	n.deliverBackup(rec, req, "")
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
}

func TestTelegramBackupSettingsReadFailure(t *testing.T) {
	n := testPanel(t)
	key := filepath.Join(t.TempDir(), "key")
	if err := nodestore.CreateBackupKey(key); err != nil {
		t.Fatal(err)
	}
	t.Setenv(nodestore.BackupKeyEnv, key)
	if _, err := n.DB.ExecContext(t.Context(), "INSERT INTO bot_settings(id,encrypted) VALUES(1,X'01')"); err != nil {
		t.Fatal(err)
	}
	n.Recover = func(_, used, _ string, _ []string) (recovery.Report, error) {
		t.Errorf("export attempted despite unreadable settings, used host key: %t", used == key)
		return recovery.Report{}, errors.New("unexpected export")
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/console/backup", nil)
	r.PostForm = url.Values{"delivery": {"telegram"}, "chat": {"123"}}
	w := httptest.NewRecorder()
	n.downloadBackup(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "unavailable\n" {
		t.Fatalf("unexpected backup response: %d (%d bytes)", w.Code, w.Body.Len())
	}
}

func TestScheduledBackup(t *testing.T) {
	n := testPanel(t)
	n.Recover = recovery.Attach(nil).Recover
	key := filepath.Join(t.TempDir(), "key")
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	saveTestBot(t, n, "123")
	ctx := t.Context()
	r := httptest.NewRequestWithContext(ctx, "POST", integrationPath, nil)
	r.PostForm = url.Values{"period": {"daily"}, "chat": {"999"}}
	if n.scheduleBackup(r) == nil {
		t.Fatal("unexpected recipient")
	}
	r.PostForm.Set("chat", "123")
	if err := n.scheduleBackup(r); err != nil {
		t.Fatal(err)
	}
	due := n.backupSchedule(ctx).Due
	if due < time.Now().Unix()+86390 {
		t.Fatal(due)
	}
	calls := 0
	send := func(_ context.Context, _, chat, path string) error {
		calls++
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 || chat != "123" {
			t.Fatal(err)
		}
		return errors.New("lost acknowledgement")
	}
	n.runBackup(ctx, due-1, send)
	if calls != 0 {
		t.Fatal("early delivery")
	}
	n.runBackup(ctx, due, send)
	n.runBackup(ctx, due+1, send)
	s := n.backupSchedule(ctx)
	if calls != 1 || s.Status != "unknown" || s.Due != due+86400 {
		t.Fatal(calls, s)
	}
	// Use a loopback-only Bot API. A successful response must advance
	// the schedule and the delivered document must contain the encrypted master.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !strings.HasSuffix(req.URL.Path, "/sendDocument") || req.FormValue("chat_id") != "123" {
			t.Error("wrong endpoint or recipient")
		}
		file, header, err := req.FormFile("document")
		if err != nil {
			t.Error(err)
			return
		}
		defer file.Close()
		bundle, err := zip.NewReader(file, header.Size)
		if err != nil || header.Filename != "netaro.zip" || len(bundle.File) != 1 || bundle.File[0].Name != "master.bin" {
			t.Error("bad cluster archive")
			return
		}
		r, err := bundle.File[0].Open()
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Error(err)
			return
		}
		box, err := nodestore.Vault(key)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err = nodestore.DecodeArchive(box, raw, nodestore.RoleMaster); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()
	base, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("missing TLS test transport")
	}
	transport := base.Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	n.runBackup(ctx, s.Due, func(ctx context.Context, token, chat, path string) error {
		file, e := os.Open(path)
		if e != nil {
			return e
		}
		defer file.Close()
		request, e := backupDocument(token, chat, file)
		if e != nil {
			return e
		}
		doc, e := telegram.Send(ctx, request, transport)
		if e != nil {
			return e
		}
		return telegram.CheckResponse(doc)
	})
	if result := n.backupSchedule(ctx); result.Status != "sent" || result.Due != s.Due+86400 {
		t.Fatal(result)
	}
	r.PostForm.Set("period", "off")
	if err := n.scheduleBackup(r); err != nil || n.backupSchedule(ctx).Due != 0 {
		t.Fatal(err)
	}
}
