package agent

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/testsession"
)

// pair creates WireGuard nodes without running the host engine.
func prepareArchiveAgent(t *testing.T, a *Agent) int {
	t.Helper()
	target, _, err := a.Target()
	check(t, err)
	host := hostRuntime{n: a}
	for _, v := range target.Items {
		if v.IsTunnel() || v.Kind == domain.KindProfile {
			_, err = host.key(entityKey(v.ID), max(1, v.KeyGeneration), true)
			check(t, err)
		}
	}
	report, err := a.reconcile(recorded{})
	check(t, err)
	if !report.FullyApplied() {
		t.Fatal("agent not ready for publication")
	}
	return report.Applied
}

func TestClusterDownload(t *testing.T) {
	m, agents := pair(t, 100)
	m.Recover = recoverReport
	dir := t.TempDir()
	key := dir + "/key"
	check(t, nodestore.CreateBackupKey(key))
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	srv := m.Server("")
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig.Clone()
	ts.StartTLS()
	defer ts.Close()
	form := "delivery=cluster"
	download := func(want int) []byte {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/console/backup", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatalf("download status %d want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	for _, a := range agents {
		download(409)
		c, e := a.client()
		check(t, e)
		target, _, err := a.Target()
		check(t, err)
		if err := a.publishArchive(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), key, target.Revision); !errors.Is(err, domain.ErrInvalid) {
			t.Fatalf("unapplied publication: %v", err)
		}
		prepareArchiveAgent(t, a)
		// A diagnostic quoting the report must not count as an isolated gateway.
		_, err = a.DB.ExecContext(t.Context(), "UPDATE target SET diagnostics=?", "previous conflict - isolated\n")
		check(t, err)
		if err := a.publishArchive(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), key, target.Revision-1); !errors.Is(err, domain.ErrInvalid) {
			t.Fatalf("publication of a different revision than approved: %v", err)
		}
		check(t, a.publishArchive(t.Context(), c, strings.TrimPrefix(ts.URL, "https://"), key, target.Revision))
		c.CloseIdleConnections()
	}
	raw := download(200)
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	check(t, e)
	if len(z.File) != 3 {
		t.Fatal(len(z.File))
	}
	var gateways []string
	for _, f := range z.File {
		r, err := f.Open()
		check(t, err)
		b, err := io.ReadAll(r)
		check(t, err)
		check(t, r.Close())
		check(t, privatefile.Create(dir+"/"+f.Name, b))
		if f.Name != "master.bin" {
			gateways = append(gateways, dir+"/"+f.Name)
		}
	}
	info, e := recoverSet(dir+"/out", key, dir+"/master.bin", gateways)
	check(t, e)
	if !strings.HasSuffix(info, "complete=true\n") {
		t.Fatal(info)
	}
	const pass = "long-test-password"
	form += "&archive_password=" + pass
	bundle := download(200)
	t.Setenv("NETARO_BACKUP_KEY_FILE", "")
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	check(t, writer.WriteField("archive_password", pass))
	file, err := writer.CreateFormFile("bundle", "netaro.zip")
	check(t, err)
	_, err = file.Write(bundle)
	check(t, err)
	check(t, writer.Close())
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/console/recover", &buf)
	testsession.Authenticate(t, m.ServeAdmin, m.Admin, req)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rec := httptest.NewRecorder()
	m.ServeAdmin(rec, req)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	_, e = m.DB.ExecContext(t.Context(), "UPDATE gateways SET revision=revision+1")
	check(t, e)
	download(409)
}
