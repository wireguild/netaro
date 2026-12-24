package agent

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"
)

func TestJournalArchive(t *testing.T) {
	t.Setenv("NETARO_EXPORT_JOURNAL", "")
	if _, err := journalArchive(); err == nil {
		t.Fatal("missing host opt-in")
	}
	raw := []byte("line one\nline two\n")
	b, err := compressJournal(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	got, err := io.ReadAll(z)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal(err)
	}
}
