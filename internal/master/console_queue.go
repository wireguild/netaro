package master

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
)

// Requests may share the next snapshot only until its transaction starts.
// A later request may have observed a committed edit. Never cache a response.
type consoleQueue struct {
	mu      sync.Mutex
	active  chan struct{}
	pending *consoleBatch
}

type consoleBatch struct {
	err    error
	done   chan struct{}
	data   []byte
	joined bool
	retry  bool
}

// A lone request streams directly to its writer. Only queued peers need a
// common encoding. Separate queues keep the two directory formats apart.
func (q *consoleQueue) read(ctx context.Context, load func(context.Context) ([]View, error)) ([]consoleView, []byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		q.mu.Lock()
		b := q.pending

		if b == nil {
			b = &consoleBatch{done: make(chan struct{})}
			q.pending = b
			previous := q.active
			q.mu.Unlock()

			return q.run(ctx, b, previous, load)
		}

		b.joined = true
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-b.done:
			if !b.retry {
				return nil, b.data, b.err
			}
		}
	}
}

func (q *consoleQueue) run(ctx context.Context, b *consoleBatch, previous <-chan struct{}, load func(context.Context) ([]View, error)) ([]consoleView, []byte, error) {
	defer close(b.done)

	if previous != nil {
		select {
		case <-previous:
		case <-ctx.Done():
			q.mu.Lock()
			q.pending = nil
			q.mu.Unlock()

			b.retry = true

			return nil, nil, ctx.Err()
		}
	}

	next := make(chan struct{})

	q.mu.Lock()
	q.pending = nil
	q.active = next
	q.mu.Unlock()

	// Group requests during row preparation. The next SQLite read can
	// overlap encoding, but never serves a snapshot taken before the request.
	rows, err := func() ([]consoleView, error) {
		defer close(next)

		views, e := load(ctx)
		if e != nil {
			return nil, e
		}

		return consoleRows(views), nil
	}()
	if err != nil {
		b.err = err
		b.retry = ctx.Err() != nil

		return nil, nil, err
	}

	if !b.joined {
		return rows, nil, nil
	}

	var buf bytes.Buffer

	b.err = json.NewEncoder(&buf).Encode(consoleResponse(rows))
	b.data = buf.Bytes()

	return nil, b.data, b.err
}
