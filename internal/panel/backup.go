package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/panel/backup"
)

func (p *Panel) backup(ctx context.Context, method, name string, b data.Object) (any, error) {
	switch {
	case name == keyBackup && method == http.MethodGet:
		return p.makeBackup(ctx)
	case name == "backup/encrypted" && method == http.MethodPost:
		const minBackupPasswordRunes, maxBackupPasswordRunes = 8, 128

		pw := data.String(b["password"])
		if n := len([]rune(pw)); n < minBackupPasswordRunes || n > maxBackupPasswordRunes || strings.ContainsRune(pw, 0) {
			return invalidResult("err.backup_pw", "password")
		}

		doc, err := p.makeBackup(ctx)
		if err != nil {
			return nil, err
		}

		raw, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}

		encrypted, err := backup.Encrypt(ctx, pw, raw)

		return data.Object{"data": base64.StdEncoding.EncodeToString(encrypted), keyHost: doc[keyHost]}, err
	case name == "backup/decrypt" && method == http.MethodPost:
		encrypted, err := base64.StdEncoding.DecodeString(data.String(b["data"]))
		if err != nil || !backup.IsEncrypted(encrypted) {
			return invalidResult("err.backup_format", "data")
		}

		raw, err := backup.Decrypt(ctx, data.String(b["password"]), encrypted)
		if err != nil {
			return invalidResult("err.backup_password", "password")
		}

		doc, err := backup.Decode(raw)
		if err != nil {
			return invalidResult("err.backup_format", "data")
		}

		return data.Object{keyBackup: doc}, nil
	}

	return nil, missing()
}

func (p *Panel) makeBackup(ctx context.Context) (data.Object, error) {
	p.targetMu.Lock()
	defer p.targetMu.Unlock()

	snapshot := p.store.BackupSnapshot()
	current := p.current()

	files, err := p.cfg.Discovery.BackupFiles(ctx, current.target, current.config != nil)
	if err != nil {
		return nil, err
	}

	var server any
	if files != nil {
		server = data.Object{keyKind: files.Kind, keyConf: files.ConfigName, "files": files.Files}
	}

	traffic, err := p.documents().Object(trafficFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read traffic history for backup: %w", err)
	}

	return data.Object{
		"format": backup.Format, keyVersion: 1, "panel_version": Version, keyCreated: data.Now(), keyHost: p.publicHost(snapshot),
		keyState: snapshot, keyTraffic: traffic, keyServer: server,
	}, nil
}
