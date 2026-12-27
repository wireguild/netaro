package syncwire

import (
	"encoding/binary"
	"io"
	"unsafe"

	"github.com/wireguild/netaro/internal/domain"
)

const SectionHeader = "Netaro-Route-Sections"

// WriteChunkBytes caps each write of route sections and JSON replies.
const WriteChunkBytes = 64 << 10

// WriteSections sends frames before JSON so the JSON decoder never buffers or
// base64-encodes the catalog. A zero length terminates the stream.
func WriteSections(w io.Writer, sections map[string]string) error {
	// Enforce the reader's limits before emitting any part of the manifest.
	if len(sections) > domain.MaxRouteSections {
		return domain.ErrInvalid
	}

	remaining := domain.MaxRouteBytes
	for _, body := range sections {
		if len(body) == 0 || len(body) > domain.MaxRouteSectionBytes || len(body) > remaining {
			return domain.ErrInvalid
		}

		remaining -= len(body)
	}

	var size [8]byte
	for _, body := range sections {
		binary.BigEndian.PutUint64(size[:], uint64(len(body)))

		if err := writeChunks(w, size[:]); err != nil {
			return err
		}

		// io.Writer must neither retain nor modify its argument. Keep this
		// read-only alias local and never return it to a caller or buffer pool.
		if err := writeChunks(w, unsafe.Slice(unsafe.StringData(body), len(body))); err != nil {
			return err
		}
	}

	clear(size[:])

	return writeChunks(w, size[:])
}

func writeChunks(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n := min(len(data), WriteChunkBytes)

		written, err := w.Write(data[:n])
		if err != nil {
			return err
		}

		if written != n {
			return io.ErrShortWrite
		}

		data = data[n:]
	}

	return nil
}

func ReadSections(r io.Reader) (map[string]string, error) {
	sections := map[string]string{}
	remaining := uint64(domain.MaxRouteBytes)

	var size [8]byte
	for count := 0; ; count++ {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}

		n := binary.BigEndian.Uint64(size[:])
		if n == 0 {
			return sections, nil
		}

		if n > domain.MaxRouteSectionBytes || n > remaining || count >= domain.MaxRouteSections {
			return nil, domain.ErrInvalid
		}

		remaining -= n

		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}

		// Each frame owns its allocation. io.Reader cannot retain it after
		// Read returns. Transfer it to the immutable string without a copy.
		body := unsafe.String(unsafe.SliceData(data), len(data))
		sections[domain.RouteHash(body)] = body
	}
}
