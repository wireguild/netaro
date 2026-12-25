package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"time"
)

// Only a host administrator can opt in to exporting the system journal.
func journalArchive() ([]byte, error) {
	if os.Getenv("NETARO_EXPORT_JOURNAL") != envYes {
		return nil, os.ErrPermission
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "journalctl", "--no-pager", "-o", "short-iso-precise")

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}

	if err = cmd.Start(); err != nil {
		return nil, err
	}

	data, err := compressJournal(pipe)
	if err != nil {
		cancel()
	}

	if e := cmd.Wait(); err == nil {
		err = e
	}

	return data, err
}

func compressJournal(r io.Reader) ([]byte, error) {
	const limit = 24 << 20

	var out bytes.Buffer

	writer := gzip.NewWriter(&out)

	size, err := io.Copy(writer, io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}

	if size == 0 || size > limit {
		return nil, io.ErrUnexpectedEOF
	}

	if err = writer.Close(); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}
