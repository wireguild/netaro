package master

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/privatefile"
	"github.com/wireguild/netaro/internal/recovery"
	"github.com/wireguild/netaro/internal/testsession"
)

func TestBrowserRecovery(t *testing.T) {
	m := testPanel(t)
	dir := t.TempDir()
	key, archive := filepath.Join(dir, "key"), filepath.Join(dir, "archive")
	t.Setenv("NETARO_BACKUP_KEY_FILE", key)
	if err := privatefile.Create(key, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := m.Backup(key, archive); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	m.Recover = recovery.Attach(nil).Recover
	url := restorePath + "?preview=1"
	var restoredPassword, report string
	request := func(field string, b []byte, want int, pass ...string) string {
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)
		if len(pass) > 0 {
			if e := writer.WriteField(archivePassword, pass[0]); e != nil {
				t.Fatal(e)
			}
		}
		f, e := writer.CreateFormFile(field, "../../master")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(b); e != nil {
			t.Fatal(e)
		}
		if e = writer.Close(); e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequestWithContext(t.Context(), "POST", url, &buf)
		testsession.Authenticate(t, m.ServeAdmin, m.Admin, r)
		r.Header.Set("Content-Type", writer.FormDataContentType())
		w := httptest.NewRecorder()
		m.ServeAdmin(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
		if want != 200 {
			return ""
		}
		var data struct {
			Report    string
			Directory string
			Password  string
		}
		if e = json.Unmarshal(w.Body.Bytes(), &data); e != nil {
			t.Fatal(e)
		}
		restoredPassword, report = data.Password, data.Report
		return data.Directory
	}
	request("master", raw[:10], 409)
	if request("master", raw, 200) != "" || restoredPassword != "" {
		t.Fatal("preview retained files or revealed unused credentials")
	}
	if paths, e := filepath.Glob(filepath.Join(m.Dir, "restore-*")); e != nil || len(paths) != 0 {
		t.Fatal(paths, e)
	}
	url = restorePath
	target := request("master", raw, 200)
	paths, err := filepath.Glob(filepath.Join(m.Dir, "restore-*"))
	if err != nil || len(paths) != 1 || target != filepath.Join(paths[0], "cluster") {
		t.Fatal("restore cleanup", paths, err)
	}
	clone, err := nodestore.Open(filepath.Join(target, nodestore.RoleMaster), nodestore.RoleMaster)
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Close()
	cloneMaster := Master{Store: clone}
	if restoredPassword == "" || !cloneMaster.password(restoredPassword) || cloneMaster.password(m.Admin) || clone.Admin != "" || !m.password(m.Admin) {
		t.Fatal("identity")
	}
	zipPath, err := m.packCluster(t.Context(), archive, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	request("bundle", bundle[:len(bundle)/2], 409)
	request("bundle", bundle, 200)
	t.Setenv("NETARO_BACKUP_KEY_FILE", "")
	// Older HTTP exports accepted non-UTF-8 bytes in the password.
	const legacyPassword = "test-password-\xff"
	legacyPath, err := m.exportBackup(t.Context(), t.TempDir(), legacyPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	request("master", legacy, 200, legacyPassword)

	const password = "long test passphrase"
	for _, field := range []string{"master", "bundle"} {
		path, e := m.exportBackup(t.Context(), t.TempDir(), password, field == "bundle")
		if e != nil {
			t.Fatal(e)
		}
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		request(field, data, 409, "incorrect passphrase")
		request(field, data, 200, password)
		data[len(data)/2] ^= 1
		request(field, data, 409, password)
	}
	// An explicit master-only restore must still work with registered gateways.
	inv, err := m.Invite()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.DB.ExecContext(t.Context(), "UPDATE gateways SET peer=randomblob(32) WHERE id=?", nodestore.IDKey(inv.ID)); err != nil {
		t.Fatal(err)
	}
	path, err := m.exportBackup(t.Context(), t.TempDir(), password, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var partial bytes.Buffer
	zipWriter := zip.NewWriter(&partial)
	member, err := zipWriter.CreateHeader(&zip.FileHeader{Name: masterArchiveName, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = member.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = zipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	request("bundle", partial.Bytes(), 409, password)
	url = restorePath + "?preview=1"
	if request("master", data, 200, password) != "" || restoredPassword != "" || !strings.Contains(report, inv.ID.String()+" missing") || !strings.HasSuffix(report, "complete=false\n") {
		t.Fatal("missing incomplete preview", report)
	}
	url = restorePath
	result := request("master", data, 200, password)
	if result == "" || restoredPassword == "" || !strings.Contains(report, inv.ID.String()+" missing") {
		t.Fatal("missing restored master", report)
	}
	if _, err = os.Stat(filepath.Join(result, "master", "master.sqlite")); err != nil {
		t.Fatal(err)
	}
}

func TestBackupPartSequence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		count  int
		bundle bool
		want   bool
	}{
		{"agent", 0, false, false},
		{"master", 0, false, true},
		{"bundle", 0, false, true},
		{"master", 1, false, false},
		{"agent", 1, true, false},
		{"agent", 64, false, true},
		{"agent", 65, false, false},
	} {
		if got := validBackupPart(tc.name, tc.count, tc.bundle); got != tc.want {
			t.Errorf("part %q after %d files (bundle %t): got %t, want %t", tc.name, tc.count, tc.bundle, got, tc.want)
		}
	}
}

func TestPasswordExportIncludesHeaderInSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), masterArchiveName)
	header := make([]byte, len(formatMarker)+saltSize)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxArchivePartBytes-int64(len(header))+1); err != nil {
		t.Fatal(err)
	}
	if _, err := passwordExport(path, header); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("oversized export: %v", err)
	}
}

func TestRestoreTruncatedBoundary(t *testing.T) {
	m := testPanel(t)
	t.Setenv("NETARO_BACKUP_KEY_FILE", "unused")
	m.Recover = func(_, _, _ string, _ []string) (recovery.Report, error) {
		t.Error("attempted recovery without a closing multipart boundary")
		return recovery.Report{}, nil
	}
	for _, end := range []string{"", "\r", "\r\n", "\r\nContent-Disposition: form-data; name=\"agent\"\r\n"} {
		body := "--part\r\nContent-Disposition: form-data; name=\"master\"\r\n\r\narchive\r\n--part" + end
		r := httptest.NewRequestWithContext(t.Context(), "POST", restorePath, strings.NewReader(body))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=part")
		w := httptest.NewRecorder()
		m.restore(w, r)
		if w.Code != 400 {
			t.Errorf("truncated delimiter ending in %q: status %d", end, w.Code)
		}
	}
	if paths, err := filepath.Glob(filepath.Join(m.Dir, "restore-*")); err != nil || len(paths) != 0 {
		t.Fatal(paths, err)
	}
}
