package quicinitial

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQUICInitialHeaderProtectionVectors(t *testing.T) {
	// Client Initial examples from RFC 9001 A.2 and RFC 9369 A.2.
	dcid := decodeInitialTestHex(t, "8394c8f03e515708")
	for _, row := range []struct {
		version uint32
		sample  string
		mask    string
	}{
		{quicV1, "d1b1c98dd7689fb8ec11d242b123dc9b", "437b9aec36"},
		{quicV2, "ffe67b6abcdb4298b485dd04de806071", "94a0c95e80"},
	} {
		sample := decodeInitialTestHex(t, row.sample)
		var keys initialKeys
		keys.prepare(row.version, dcid)
		var mask [16]byte
		keys.hp.Encrypt(mask[:], sample)
		if got := hex.EncodeToString(mask[:5]); got != row.mask {
			t.Errorf("QUIC version %x mask = %s, want %s", row.version, got, row.mask)
		}
	}
}

func TestUsesInitialKeysAfterServerChangesDestinationID(t *testing.T) {
	const original = "client-initial-id"
	const server = "server-id"
	for _, row := range []struct {
		name        string
		version     uint32
		initialByte byte
	}{
		{"v1", quicV1, 0xc0},
		{"v2", quicV2, 0xd0},
	} {
		t.Run(row.name, func(t *testing.T) {
			ack := sealInitialTestACK(row.version, row.initialByte, server, original)
			fresh := sealInitialTestACK(row.version, row.initialByte, server, server)
			for _, tc := range []struct {
				name     string
				datagram []byte
				want     bool
			}{
				{"ack", ack, true},
				{"coalesced_with_short_header", append(bytes.Clone(ack), 0x40), true},
				{"empty_server_id", sealInitialTestACK(row.version, row.initialByte, "", original), true},
				{"different_keys", fresh, false},
				{"coalesced_with_different_keys", append(bytes.Clone(ack), fresh...), false},
				{"truncated_ack", ack[:len(ack)-1], false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := UsesInitialKeys(tc.datagram, original); got != tc.want {
						t.Errorf("UsesInitialKeys = %t, want %t", got, tc.want)
					}
				})
			}
		})
	}
}

func FuzzQUICInitial(f *testing.F) {
	f.Add([]byte{}, []byte{})
	for _, version := range []string{"v1", "v2"} {
		packets := readInitialTestFlight(f, version)
		f.Add(packets[0], packets[1])
	}
	f.Fuzz(func(t *testing.T, first, second []byte) {
		if len(first) > 65535 || len(second) > 65535 {
			t.Skip("datagram exceeds the fixture's UDP size limit")
		}
		originalFirst, originalSecond := bytes.Clone(first), bytes.Clone(second)
		name, ok := ServerName([][]byte{first, second})
		if !bytes.Equal(first, originalFirst) || !bytes.Equal(second, originalSecond) {
			t.Fatal("ServerName modified an input datagram")
		}
		// A parsed ClientHello may omit SNI. An empty datagram contributes no CRYPTO data.
		if got, parsed := ServerName([][]byte{nil, originalFirst, originalSecond}); got != name || parsed != ok {
			t.Errorf("with empty datagram ServerName = (%q, %t), want (%q, %t)", got, parsed, name, ok)
		}
	})
}

func TestInitialNameAssemblesChromiumQUIC(t *testing.T) {
	// Captured split ClientHellos.
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			datagrams := readInitialTestFlight(t, version)
			for _, tc := range []struct {
				name   string
				flight [][]byte
				want   string
			}{
				{"in_order", datagrams[:], "quic.test"},
				{"reversed", [][]byte{datagrams[1], datagrams[0]}, "quic.test"},
				{"first_only", datagrams[:1], ""},
				{"second_only", datagrams[1:], ""},
				{"truncated_second", [][]byte{datagrams[0], datagrams[1][:len(datagrams[1])-1]}, ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					name, ok := ServerName(tc.flight)
					var f Flight
					var got string
					var parsed bool
					for _, pkt := range tc.flight {
						next := bytes.Clone(pkt)
						got, parsed = f.Add(next)
						clear(next)
					}
					if got != name || parsed != ok {
						t.Fatalf("incremental parse (%q,%v), whole flight (%q,%v)", got, parsed, name, ok)
					}
					if name != tc.want || ok != (tc.want != "") {
						t.Errorf("ServerName = (%q, %t), want (%q, %t)", name, ok, tc.want, tc.want != "")
					}
				})
			}
		})
	}
}

func BenchmarkQUICInitial(b *testing.B) {
	packets := readInitialTestFlight(b, "v2")
	for _, scenario := range []struct {
		name    string
		packets [][]byte
		want    bool
	}{
		{"complete", packets[:], true}, {"first_fragment", packets[:1], false},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if name, ok := ServerName(scenario.packets); ok != scenario.want || ok && name != "quic.test" {
					b.Fatalf("classify Initial=(%q, %t)", name, ok)
				}
			}
		})
	}
}
func TestGreasedLongHeadersKeepQUICClassification(t *testing.T) {
	for _, packet := range [][]byte{
		{0x90, 0x00, 0x00, 0x00, 0x01, 0, 0}, // QUIC v1 0-RTT.
		{0xa0, 0x6b, 0x33, 0x43, 0xcf, 0, 0}, // QUIC v2 0-RTT.
	} {
		if !IsSupportedLongHeader(packet) || IsInitial(packet) {
			t.Fatalf("misclassified a supported non-Initial long header: %x", packet)
		}
	}
}

func TestLongHeaderSourceIDLength(t *testing.T) {
	for _, v := range []struct {
		version uint32
		first   byte
	}{{quicV1, 0xc0}, {quicV2, 0xd0}} {
		for _, size := range []byte{0, 20, 21} {
			packet := binary.BigEndian.AppendUint32([]byte{v.first}, v.version)
			packet = append(packet, 1, 42, size)
			packet = append(packet, make([]byte, size)...)
			packet = append(packet, 0, 1, 0) // empty token, one byte of payload
			_, _, pos, end := longHeader(packet)
			if size > 20 {
				if end != 0 {
					t.Errorf("version %x accepted a %d-byte source ID", v.version, size)
				}
			} else if end != len(packet) || pos != end-1 {
				t.Errorf("version %x, source ID length %d: unexpected payload bounds %d:%d", v.version, size, pos, end)
			}
		}
	}
}

func sealInitialTestACK(version uint32, initialByte byte, headerID, keyID string) []byte {
	var keys initialKeys
	keys.prepare(version, []byte(keyID))
	// ACK with zero ranges, followed by padding. Use packet number zero.
	payload := []byte{2, 0, 0, 0, 0, 0, 0, 0}
	header := binary.BigEndian.AppendUint32([]byte{initialByte}, version)
	header = append(header, byte(len(headerID)))
	header = append(header, headerID...)
	header = append(header, 0, 0, byte(1+len(payload)+keys.aead.Overhead()), 0)
	pnOffset := len(header) - 1
	packet := keys.aead.Seal(header, keys.nonce, payload, header)
	var mask [16]byte
	keys.hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 15
	packet[pnOffset] ^= mask[1]
	return packet
}

func readInitialTestFlight(t testing.TB, version string) [2][]byte {
	t.Helper()
	file := filepath.Join("testdata", "quic-chromium153-"+version+".hex")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read QUIC fixture %s: %v", file, err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != 2 {
		t.Fatalf("QUIC fixture %s has %d datagrams, want 2", file, len(lines))
	}
	var datagrams [2][]byte
	for i, line := range lines {
		datagrams[i] = decodeInitialTestHex(t, line)
		if len(datagrams[i]) < 2 {
			t.Fatalf("QUIC fixture %s datagram %d is too short: %d bytes", file, i+1, len(datagrams[i]))
		}
	}
	return datagrams
}

func decodeInitialTestHex(t testing.TB, text string) []byte {
	t.Helper()
	value, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("decode QUIC hex fixture: %v", err)
	}
	return value
}
