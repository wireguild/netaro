package dnswire_test

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/wireguild/netaro/internal/dnswire"
)

func BenchmarkWriteFrame(b *testing.B) {
	for _, n := range []int{32, 1232, 16384} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			data := bytes.Repeat([]byte{0x42}, n)
			var dst bytes.Buffer
			dst.Grow(n + 2)
			for b.Loop() {
				dst.Reset()
				if err := dnswire.WriteFrame(&dst, data); err != nil || dst.Len() != n+2 || int(binary.BigEndian.Uint16(dst.Bytes())) != n || !bytes.Equal(dst.Bytes()[2:], data) {
					b.Fatal("invalid DNS frame", err)
				}
			}
		})
	}
}
