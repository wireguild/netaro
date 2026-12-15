package dnshistory

import (
	"context"
	"database/sql"
	"log/slog"
	"sync/atomic"
	"time"
)

const queueSize = 4096

// Recorder buffers completed queries independently of DNS response delivery.
type Recorder struct {
	queue   chan Entry
	dropped atomic.Uint64
}

// NewRecorder creates a recorder with a bounded queue.
func NewRecorder() *Recorder { return &Recorder{queue: make(chan Entry, queueSize)} }

// Add queues a DNS observation or counts it as dropped if the queue is full.
func (r *Recorder) Add(entry Entry) {
	select {
	case r.queue <- entry:
	default:
		r.dropped.Add(1)
	}
}

// Run drains pending observations into history storage.
func (r *Recorder) Run(ctx context.Context, dir string, limit func() int64) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	var db *sql.DB
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	var (
		batch     []Entry
		lastError string
		lastLimit int64
	)

	flush := func(timeout time.Duration) {
		for range len(r.queue) {
			batch = append(batch, <-r.queue)
		}

		if excess := len(batch) - queueSize; excess > 0 {
			copy(batch, batch[excess:])
			clear(batch[queueSize:])
			batch = batch[:queueSize]

			r.dropped.Add(uint64(excess))
		}

		if dropped := r.dropped.Swap(0); dropped > 0 {
			slog.WarnContext(ctx, "DNS history buffer full", slog.Any("dropped", dropped))
		}

		capacity := limit()
		if len(batch) == 0 && (db == nil || capacity == lastLimit) {
			return
		}

		var err error
		if db == nil {
			db, err = Open(dir)
		}

		if err == nil {
			job, cancel := context.WithTimeout(context.Background(), timeout)
			err = Write(job, db, batch, capacity)

			cancel()
		}

		if err != nil {
			if lastError != err.Error() {
				lastError = err.Error()
				slog.WarnContext(ctx, "save DNS history", slog.Any("error", err))
			}

			return
		}

		lastError = ""
		lastLimit = capacity

		clear(batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			flush(150 * time.Millisecond)
			return
		case <-ticker.C:
			flush(time.Second)
		}
	}
}
