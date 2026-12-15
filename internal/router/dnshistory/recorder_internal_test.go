package dnshistory

import (
	"context"
	"testing"
)

func TestRecorderFlushesPendingEntriesOnShutdown(t *testing.T) {
	dir := t.TempDir()
	recorder := NewRecorder()
	for _, at := range []int64{10, 30, 20} {
		recorder.Add(Entry{AtMS: at, Domain: "example.test", Response: "NOERROR"})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	recorder.Run(ctx, dir, func() int64 { return 2 })

	page, err := Read(t.Context(), dir, 0, "")
	if err != nil || page.Stats.Total != 2 || len(page.Items) != 2 ||
		page.Items[0].AtMS != 20 || page.Items[1].AtMS != 30 {
		t.Fatalf("shutdown history = %+v, %v, want two most recently recorded queries", page, err)
	}

	if err := Expire(t.Context(), dir, 30); err != nil {
		t.Fatal(err)
	}
	page, err = Read(t.Context(), dir, 0, "")
	if err != nil || page.Stats.Total != 1 || len(page.Items) != 1 || page.Items[0].AtMS != 30 {
		t.Fatalf("history after expiry = %+v, %v, want only query at cutoff", page, err)
	}
}
