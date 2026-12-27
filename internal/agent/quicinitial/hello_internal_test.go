package quicinitial

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"
)

// Build the handshake message directly, without a TLS record header.
func testClientHello(extensions ...[]byte) []byte {
	body := make([]byte, 34)
	body[0], body[1] = 3, 3
	// Empty session ID, TLS_AES_128_GCM_SHA256, null compression.
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	ext := []byte{0, 43, 0, 3, 2, 3, 4, 0, 57, 0, 0} // TLS 1.3 and QUIC transport parameters.
	for _, e := range extensions {
		ext = append(ext, e...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	return append(binary.BigEndian.AppendUint32(nil, 1<<24|uint32(len(body))), body...)
}

func TestClientHelloName(t *testing.T) {
	sni := func(name string) []byte {
		n := len(name)
		return append([]byte{0, 0, 0, byte(n + 5), 0, byte(n + 3), 0, 0, byte(n)}, name...)
	}
	host := sni("MiXeD.test")
	grease := []byte{0x2a, 0x2a, 0, 2, 1, 2}
	complete := testClientHello(host)
	for _, tc := range []struct {
		name string
		data []byte
		want string
		ok   bool
	}{
		{"mixed_case", complete, "MiXeD.test", true},
		{"grease", testClientHello(grease, host), "MiXeD.test", true},
		{"no_sni", testClientHello(), "", true},
		{"empty_name", testClientHello(sni("")), "", false},
		{"trailing_dot", testClientHello(sni("example.test.")), "", false},
		{"duplicate_sni", testClientHello(host, host), "", false},
		{"truncated", complete[:len(complete)-1], "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := bytes.Clone(tc.data)
			name, ok := clientHelloName(tc.data)
			if name != tc.want || ok != tc.ok {
				t.Errorf("got (%q, %t), want (%q, %t)", name, ok, tc.want, tc.ok)
			}
			if !bytes.Equal(original, tc.data) {
				t.Fatal("modified handshake")
			}
		})
	}
}

func TestAssembledName(t *testing.T) {
	hello := testClientHello([]byte{0, 0, 0, 9, 0, 7, 0, 0, 4, 't', 'e', 's', 't'})
	full := piece{0, hello}
	for _, tc := range []struct {
		name  string
		parts []piece
		ok    bool
	}{
		{"split_header", []piece{{2, hello[2:]}, {0, hello[:2]}}, true},
		{"identical_overlap", []piece{{3, hello[3:]}, {0, hello[:12]}}, true},
		{"nested", []piece{full, {4, hello[4:8]}, full}, true},
		{"conflict", []piece{full, {4, []byte{1}}}, false},
		{"missing_zero_byte", []piece{{0, hello[:4]}, {5, hello[5:]}}, false},
		{"missing_prefix", []piece{{1, hello[1:]}}, false},
		{"separate_runs", []piece{full, {8000, []byte{1}}, {64000, []byte{2, 3}}, {64001, []byte{3}}}, true},
		{"separate_conflict", []piece{full, {8000, []byte{1}}, {64000, []byte{2, 3}}, {64001, []byte{4}}}, false},
		{"later_gap", []piece{full, {100, []byte{1}}}, true},
		{"later_conflict", []piece{full, {100, []byte{1}}, {100, []byte{2}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, ok := assembledName(tc.parts)
			if ok != tc.ok || ok && name != "test" || !ok && name != "" {
				t.Fatalf("got (%q, %t), want decoded=%t", name, ok, tc.ok)
			}
		})
	}
}

func TestClientHelloSizeLimit(t *testing.T) {
	for _, n := range []int{16384, 16385} {
		padding := make([]byte, n-len(testClientHello()))
		binary.BigEndian.PutUint16(padding, 21)
		binary.BigEndian.PutUint16(padding[2:], uint16(len(padding)-4))
		hello := testClientHello(padding)
		if name, ok := assembledName([]piece{{0, hello}}); name != "" || ok != (n == 16384) {
			t.Errorf("%d-byte ClientHello = (%q, %t)", n, name, ok)
		}
	}
}

func TestAppendCryptoPiecesRollback(t *testing.T) {
	// A malformed frame discards only the pieces from its own packet.
	prior := []piece{{0, []byte{1, 2}}}
	got := appendCryptoPieces(prior, []byte{6, 2, 1, 3, 6})
	if len(got) != 1 || got[0].offset != 0 || !bytes.Equal(got[0].bytes, []byte{1, 2}) {
		t.Fatalf("previous packet changed: %v", got)
	}
}

func TestCryptoPiecesAcrossACK(t *testing.T) {
	crypto := []byte{6, 2, 1, 42}
	for _, ack := range [][]byte{
		{2, 5, 0, 1, 0, 0, 1},
		{3, 5, 0, 1, 0, 0, 1, 2, 1, 0},
	} {
		got := appendCryptoPieces(nil, slices.Concat(ack, crypto))
		if len(got) != 1 || got[0].offset != 2 || !bytes.Equal(got[0].bytes, []byte{42}) {
			t.Errorf("lost CRYPTO after %x: %v", ack, got)
		}
		for cut := 1; cut < len(ack); cut++ {
			if got := appendCryptoPieces(nil, slices.Concat(crypto, ack[:cut])); len(got) != 0 {
				t.Errorf("accepted truncated ACK %x: %v", ack[:cut], got)
			}
		}
	}
}
