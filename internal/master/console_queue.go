package master

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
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
	return readSnapshot(ctx, q, func(ctx context.Context) ([]consoleView, error) {
		views, err := load(ctx)
		if err != nil {
			return nil, err
		}

		return consoleRows(views), nil
	}, func(rows []consoleView) ([]byte, error) {
		var buf bytes.Buffer

		err := json.NewEncoder(&buf).Encode(consoleResponse(rows))

		return buf.Bytes(), err
	})
}

func readSnapshot[T any](ctx context.Context, q *consoleQueue, load func(context.Context) ([]T, error), encode func([]T) ([]byte, error)) ([]T, []byte, error) {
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

			return runSnapshot(ctx, q, b, previous, load, encode)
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

func runSnapshot[T any](ctx context.Context, q *consoleQueue, b *consoleBatch, previous <-chan struct{}, load func(context.Context) ([]T, error), encode func([]T) ([]byte, error)) ([]T, []byte, error) {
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

	// With one scheduler P, a busy reader can start another SQLite scan
	// before any of its peers get to join the pending batch. Yield once
	// before fixing the snapshot boundary, without holding the queue lock.
	if runtime.GOMAXPROCS(0) == 1 {
		runtime.Gosched()
	}

	next := make(chan struct{})

	q.mu.Lock()
	q.pending = nil
	q.active = next
	q.mu.Unlock()

	// Group requests during row preparation. The next SQLite read can
	// overlap encoding, but never serves a snapshot taken before the request.
	rows, err := func() ([]T, error) {
		defer close(next)

		return load(ctx)
	}()
	if err != nil {
		b.err = err
		b.retry = ctx.Err() != nil

		return nil, nil, err
	}

	if !b.joined {
		return rows, nil, nil
	}

	b.data, b.err = encode(rows)

	return nil, b.data, b.err
}
