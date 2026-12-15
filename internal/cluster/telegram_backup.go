package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/wireguild/netaro/internal/web"
)

const maxTelegramBackupBodyBytes = 256

var errTelegramDispatchChanged = errors.New("scheduled Telegram backup dispatch changed")

type operationDeadlineKey struct{}

// OperationDeadline returns the operation deadline carried by ctx.
func OperationDeadline(ctx context.Context) time.Time {
	deadline, _ := ctx.Value(operationDeadlineKey{}).(time.Time)
	return deadline
}

func (a Action) telegramBackup() bool {
	return a.Method == http.MethodPost && a.Endpoint() == "v1/"+web.TelegramBackupsResource
}

func (a Action) telegramBackupRevision() string {
	if a.Query != "" || len(a.Body) > maxTelegramBackupBodyBytes {
		return ""
	}

	var body map[string]string
	if json.Unmarshal(a.Body, &body) == nil && len(body) == 1 && web.ValidTelegramBackupRevision(body["revision"]) {
		return body["revision"]
	}

	return ""
}

// Persist the delivery boundary before returning a backup in any poll reply.
// A planned export can resume only commands that have never crossed it.
func (m *Master) markTelegramDispatched(ctx context.Context, node, id string) (control, error) {
	err := m.changeControl(ctx, func(c *control) error {
		if !c.permitsNode(node) {
			return ErrUnknownNode
		}

		for i := range c.Operations[node] {
			op := &c.Operations[node][i]
			if op.ID == id && op.Result == nil && !op.Dispatched && op.Deadline.After(time.Now()) {
				op.Dispatched = true
				return nil
			}
		}

		return errTelegramDispatchChanged
	})
	if err != nil && !errors.Is(err, errTelegramDispatchChanged) && !errors.Is(err, ErrFenced) {
		return control{}, err
	}

	return m.readSyncControl(ctx)
}
