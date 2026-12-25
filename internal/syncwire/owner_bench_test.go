package syncwire_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/syncwire"
)

func BenchmarkOwnerJSON(b *testing.B) {
	type oldTotal struct {
		Owner, Month   string
		Seq, Bytes, At int64
		Revision       int
	}
	type baseline struct{ Totals []oldTotal }
	type current struct{ Totals []syncwire.Total }
	var msg baseline
	for range 512 {
		msg.Totals = append(msg.Totals, oldTotal{uuid.NewV7().String(), "2026-01", 1, 1024, 1800000000, 1})
	}
	data, err := json.Marshal(msg)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("String", func(b *testing.B) {
		for b.Loop() {
			var got baseline
			if domain.DecodeMessage(bytes.NewReader(data), &got) != nil {
				b.Fatal()
			}
		}
	})
	b.Run("UUID", func(b *testing.B) {
		for b.Loop() {
			var got current
			if domain.DecodeMessage(bytes.NewReader(data), &got) != nil {
				b.Fatal()
			}
		}
	})
}
