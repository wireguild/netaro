package cluster

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/web"
)

const conditionalWriteUnsupportedCode = "err.node_conditional_write_unsupported"

var (
	errConditionalWriteUnsupported    = errors.New("node does not support conditional writes")
	errNoUnsupportedConditionalWrites = errors.New("no unsupported conditional writes to finish")
)

func (a Action) requiresConditionalWriteSupport() bool {
	if a.IfMatch == "" || a.IfNoneMatch == "" {
		return false
	}

	resource, ok := web.NodeResource(strings.TrimPrefix(a.Endpoint(), web.NodeAPIPrefix), a.Method)

	return ok && resource.ConditionalWrite(a.Method)
}

func unsupportedConditionalWrite(op Operation, report Report) bool {
	return !report.ConditionalWrites && op.Result == nil && !op.Local &&
		(!report.Busy || op.ID != report.RunningID) && op.Action.requiresConditionalWriteSupport()
}

func (m *Master) finishUnsupportedConditionalWrites(ctx context.Context, node string, c control, report Report) (control, error) {
	if c.Fenced || !slices.ContainsFunc(c.Operations[node], func(op Operation) bool {
		return unsupportedConditionalWrite(op, report)
	}) {
		return c, nil
	}

	err := m.updateControl(ctx, func(tx *sql.Tx, current *control) error {
		if !current.permitsNode(node) {
			return ErrUnknownNode
		}

		latest, err := readReport(ctx, tx, node)
		if err != nil {
			return err
		}

		var changed bool

		for i := range current.Operations[node] {
			op := &current.Operations[node][i]
			if unsupportedConditionalWrite(*op, latest) {
				op.Result = operationProblem(http.StatusNotImplemented, conditionalWriteUnsupportedCode)
				changed = true
			}
		}

		if !changed {
			return errNoUnsupportedConditionalWrites
		}

		return nil
	})
	if err != nil && !errors.Is(err, errNoUnsupportedConditionalWrites) && !errors.Is(err, ErrFenced) {
		return c, err
	}

	return m.readSyncControl(ctx)
}
