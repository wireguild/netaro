// Package quicinitial decodes the client hello carried by QUIC Initial packets.
package quicinitial

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"math"
	"slices"

	"github.com/wireguild/netaro/internal/agent/tlshello"
)

const (
	quicV1 = 1
	quicV2 = 0x6b3343cf
)

// MaxConnectionIDBytes is the largest source or destination connection ID accepted
// in the long header of the supported QUIC versions.
const MaxConnectionIDBytes = 20

const (
	maxClientHelloBytes       = 65_535
	maxPacketNumberBytes      = 4
	headerProtectionSampleEnd = maxPacketNumberBytes + aes.BlockSize
)

const (
	quicSalt1 = "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a"
	quicSalt2 = "\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9"
)

type piece struct {
	offset int
	bytes  []byte
}

type initialKeys struct {
	version   uint32
	dcid      [MaxConnectionIDBytes]byte
	dcidLen   int
	hp        cipher.Block
	aead      cipher.AEAD
	nonce     []byte
	nonceTail uint64
}

// Flight collects the decrypted fragments of a single bounded Initial
// flight. The caller can reuse the receive buffer immediately after Add.
type Flight struct {
	keys      initialKeys
	fragments []piece
}

// Add inspects only the new datagram and checks all overlaps before
// returning a complete ClientHello. Discard the flight after a decision.
func (f *Flight) Add(datagram []byte) (string, bool) {
	f.fragments = appendInitialPieces(f.fragments, datagram, &f.keys)
	return assembledName(f.fragments)
}

// ServerName reports the SNI and whether the client hello was decoded.
func ServerName(datagrams [][]byte) (string, bool) {
	var keys initialKeys

	fragments := make([]piece, 0, 16)
	for _, d := range datagrams {
		fragments = appendInitialPieces(fragments, d, &keys)
	}

	return assembledName(fragments)
}

// Sort by stream offset to copy whole fragments and compare only overlaps.
func assembledName(fragments []piece) (string, bool) {
	const (
		handshakeHeaderSize = 4
		clientHelloType     = 1
	)

	slices.SortFunc(fragments, func(a, b piece) int { return a.offset - b.offset })

	var buf [4096]byte

	assembled := buf[:0]
	// Keep disjoint runs adjacent in memory. A large offset must not
	// allocate space for a gap. Still check conflicts beyond the first gap.
	gap := 0
	prefix := 0

	for _, p := range fragments {
		if p.offset > len(assembled)+gap {
			if prefix < handshakeHeaderSize {
				return "", false
			}

			gap = p.offset - len(assembled)
		}

		start := p.offset - gap

		overlap := min(len(assembled)-start, len(p.bytes))
		if !bytes.Equal(assembled[start:start+overlap], p.bytes[:overlap]) {
			return "", false
		}

		assembled = append(assembled, p.bytes[overlap:]...)
		if gap == 0 {
			prefix = len(assembled)
		}
	}

	if prefix < handshakeHeaderSize || assembled[0] != clientHelloType {
		return "", false
	}

	end := handshakeHeaderSize + (int(assembled[1])<<16 | int(assembled[2])<<8 | int(assembled[3]))
	if end > prefix {
		return "", false
	}

	return clientHelloName(assembled[:end])
}

// QUIC carries bare handshake messages. Supply the record header expected
// by crypto/tls locally, keeping the previous 16 KiB plaintext limit.
func clientHelloName(data []byte) (string, bool) {
	const (
		handshakeRecord = 22
		maxPlaintext    = 16 << 10
	)

	size := len(data)
	if size > maxPlaintext {
		return "", false
	}

	record := make([]byte, 0, 5+size)
	record = append(record, handshakeRecord)
	record = binary.BigEndian.AppendUint16(record, tls.VersionTLS12) // TLS 1.3 legacy_record_version.
	record = binary.BigEndian.AppendUint16(record, uint16(size))
	record = append(record, data...)

	name, err := tlshello.ServerName(record)

	return name, err == nil
}

// IsInitial checks the long-header packet type for supported QUIC versions.
func IsInitial(b []byte) bool {
	if !IsSupportedLongHeader(b) {
		return false
	}

	v := binary.BigEndian.Uint32(b[1:5])
	t := (b[0] >> 4) & 3

	return v == quicV1 && t == 0 || v == quicV2 && t == 1
}

// IsSupportedLongHeader recognizes QUIC v1 and v2 even when the fixed bit is greased.
func IsSupportedLongHeader(b []byte) bool {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return false
	}

	version := binary.BigEndian.Uint32(b[1:5])

	return version == quicV1 || version == quicV2
}

// UsesInitialKeys checks whether the Initial packets in a coalesced datagram
// still use the keys derived from the previously observed destination ID.
func UsesInitialKeys(datagram []byte, keyDCID string) bool {
	if !IsInitial(datagram) {
		return false
	}

	var keys initialKeys

	for len(datagram) != 0 && datagram[0]&0x80 != 0 {
		version, _, pos, end := longHeader(datagram)
		if end == 0 {
			return false
		}

		if IsInitial(datagram) {
			if end-pos < headerProtectionSampleEnd {
				return false
			}

			keys.prepare(version, []byte(keyDCID))

			if keys.decrypt(datagram[:end], pos) == nil {
				return false
			}
		}

		datagram = datagram[end:]
	}

	return true
}

func appendInitialPieces(result []piece, datagram []byte, keys *initialKeys) []piece {
	for len(datagram) != 0 && datagram[0]&0x80 != 0 {
		version, dcid, pos, end := longHeader(datagram)
		if end == 0 || len(dcid) == 0 {
			break
		}

		if IsInitial(datagram) && end-pos >= headerProtectionSampleEnd {
			keys.prepare(version, dcid)
			result = appendCryptoPieces(result, keys.decrypt(datagram[:end], pos))
		}

		datagram = datagram[end:]
	}

	return result
}

func longHeader(b []byte) (version uint32, dcid []byte, pos, end int) {
	if len(b) < 7 {
		return version, dcid, pos, end
	}

	version = binary.BigEndian.Uint32(b[1:5])

	n := int(b[5])
	if (version != quicV1 && version != quicV2) || n > MaxConnectionIDBytes || len(b) <= 6+n {
		return version, dcid, pos, end
	}

	dcid = b[6 : 6+n]
	pos = 6 + n

	if b[pos] > MaxConnectionIDBytes {
		return version, dcid, pos, end
	}

	pos += 1 + int(b[pos])
	if IsInitial(b) {
		token, ok := variable(b, &pos)
		if !ok || token > math.MaxInt || int(token) > len(b)-pos {
			return version, dcid, pos, end
		}

		pos += int(token)
	}

	length, ok := variable(b, &pos)
	if !ok || length > math.MaxInt || int(length) > len(b)-pos || length == 0 {
		return version, dcid, pos, end
	}

	return version, dcid, pos, pos + int(length)
}

func (k *initialKeys) prepare(version uint32, dcid []byte) {
	if k.version == version && bytes.Equal(k.dcid[:k.dcidLen], dcid) {
		return
	}

	salt, prefix := quicSalt1, "quic "
	if version == quicV2 {
		salt, prefix = quicSalt2, "quicv2 "
	}

	initial, _ := hkdf.Extract(sha256.New, dcid, []byte(salt))
	client := label(initial, "client in", 32)
	k.version = version
	k.dcidLen = copy(k.dcid[:], dcid)
	k.hp, _ = aes.NewCipher(label(client, prefix+"hp", 16))
	k.nonce = label(client, prefix+"iv", 12)
	k.nonceTail = binary.BigEndian.Uint64(k.nonce[4:])
	block, _ := aes.NewCipher(label(client, prefix+"key", 16))
	k.aead, _ = cipher.NewGCM(block)
}

func (k *initialKeys) decrypt(pkt []byte, offset int) []byte {
	var mask [aes.BlockSize]byte
	k.hp.Encrypt(mask[:], pkt[offset+maxPacketNumberBytes:offset+headerProtectionSampleEnd])
	first := pkt[0] ^ (mask[0] & 15)
	n := int(first&3) + 1
	aad := bytes.Clone(pkt[:offset+n])
	aad[0] = first

	var pn uint64

	for i, maskByte := range mask[1 : n+1] {
		aad[offset+i] ^= maskByte
		pn = pn<<8 | uint64(aad[offset+i])
	}

	binary.BigEndian.PutUint64(k.nonce[4:], k.nonceTail^pn)

	plain, err := k.aead.Open(nil, k.nonce, pkt[offset+n:], aad)
	if err != nil {
		return nil
	}

	return plain
}

func appendCryptoPieces(dst []piece, plain []byte) []piece {
	out := dst

	for pos := 0; pos < len(plain); {
		// Padding commonly fills the end of a datagram with one-byte frames.
		if plain[pos] == 0 {
			for pos < len(plain) && plain[pos] == 0 {
				pos++
			}

			continue
		}

		t, ok := variable(plain, &pos)
		if !ok {
			return dst
		}

		switch t {
		case 0, 1:
		case 6:
			offset, ok := variable(plain, &pos)
			if !ok {
				return dst
			}

			size, ok := variable(plain, &pos)
			if !ok || size > math.MaxInt || int(size) > len(plain)-pos {
				return dst
			}

			if offset <= maxClientHelloBytes && size <= maxClientHelloBytes-offset && size > 0 {
				out = append(out, piece{int(offset), plain[pos : pos+int(size)]})
			}

			pos += int(size)
		case 2, 3:
			if !skipACK(plain, &pos, t == 3) {
				return dst
			}

		default:
			return out
		}
	}

	return out
}

func variable(b []byte, pos *int) (uint64, bool) {
	if *pos >= len(b) {
		return 0, false
	}

	n := 1 << uint(b[*pos]>>6)
	if n > len(b)-*pos {
		return 0, false
	}

	v := uint64(b[*pos] & 63)
	for _, c := range b[*pos+1 : *pos+n] {
		v = v<<8 | uint64(c)
	}

	*pos += n

	return v, true
}

func label(secret []byte, name string, size int) []byte {
	label := "tls13 " + name
	if size < 0 || size > math.MaxUint16 || len(label) > math.MaxUint8 {
		return nil
	}

	info := make([]byte, 0, len(label)+4)
	info = append(info, byte(size>>8), byte(size&0xff), byte(len(label)&0xff))
	info = append(info, label...)
	info = append(info, 0)
	b, _ := hkdf.Expand(sha256.New, secret, string(info), size)

	return b
}

func skipACK(plain []byte, pos *int, ecn bool) bool {
	for range 2 {
		if _, ok := variable(plain, pos); !ok {
			return false
		}
	}

	n, ok := variable(plain, pos)
	if !ok || n > math.MaxInt || int(n) > len(plain) {
		return false
	}

	fields := 1 + 2*int(n)
	if ecn {
		fields += 3
	}

	for i := 0; i < fields; i++ {
		if _, ok := variable(plain, pos); !ok {
			return false
		}
	}

	return true
}
