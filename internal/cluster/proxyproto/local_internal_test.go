package proxyproto

import (
	"bytes"
	"encoding/binary"
	"testing"
	"testing/iotest"
)

func TestLocalFraming(t *testing.T) {
	for _, size := range []int{0, 1, 65535} {
		frame := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x20, 0)
		frame = binary.BigEndian.AppendUint16(frame, uint16(size))
		frame = append(frame, make([]byte, size)...)
		r := bytes.NewReader(append(frame, 'G'))
		addr, err := proxySource(iotest.OneByteReader(r))
		if err != nil || addr != nil || r.Len() != 1 {
			t.Fatalf("LOCAL size %d: address=%v, remaining=%d, error=%v", size, addr, r.Len(), err)
		}
		if _, err := proxySource(bytes.NewReader(frame[:len(frame)-1])); err == nil {
			t.Fatalf("accepted truncated LOCAL size %d", size)
		}
	}
}

func TestUnknownProxyCommand(t *testing.T) {
	header := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x22, 0, 0, 0)
	if _, err := proxySource(bytes.NewReader(header)); err == nil {
		t.Errorf("unknown command: got %v, want invalid header", err)
	}
}
