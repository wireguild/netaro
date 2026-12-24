package domain

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ParseExitImport returns only the selected client configuration for delivery.
// An Amnezia export may also contain credentials for unrelated services.
func ParseExitImport(kind, raw string) (ExitProfile, string, error) {
	if len(raw) > MaxExitProfile {
		return ExitProfile{}, "", ErrInvalid
	}

	if kind == ExitAWG {
		link := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if data, ok := strings.CutPrefix(link, "vpn://"); ok {
			cfg, err := awgLink(data)
			if err != nil {
				return ExitProfile{}, "", ErrInvalid
			}

			raw = cfg
		}
	}

	p, err := parseExitProfile(kind, raw)
	if err != nil {
		return ExitProfile{}, "", err
	}

	return p, raw, nil
}

func decodeAmnezia(data string) ([]byte, error) {
	enc := base64.RawURLEncoding
	if strings.HasSuffix(data, "=") {
		enc = base64.URLEncoding
	}

	b, err := enc.Strict().DecodeString(data)
	if err != nil || len(b) < 5 {
		return nil, ErrInvalid
	}

	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		return b, nil
	}
	// Qt qCompress prefixes the zlib stream with the uncompressed size.
	size := binary.BigEndian.Uint32(b)
	if size == 0 || size > MaxExitProfile {
		return nil, ErrInvalid
	}

	compressed := bytes.NewReader(b[4:])

	z, err := zlib.NewReader(compressed)
	if err != nil {
		return nil, ErrInvalid
	}
	defer z.Close()

	raw, err := io.ReadAll(io.LimitReader(z, int64(size)+1))
	if err != nil || len(raw) != int(size) || compressed.Len() != 0 {
		return nil, ErrInvalid
	}

	return raw, nil
}

func awgLink(data string) (string, error) {
	raw, err := decodeAmnezia(data)
	if err != nil || !utf8.Valid(raw) {
		return "", ErrInvalid
	}

	var bundle struct {
		Default    string `json:"defaultContainer"`
		Containers []struct {
			Name string `json:"container"`
			AWG  struct {
				Last json.RawMessage `json:"last_config"`
			} `json:"awg"`
		} `json:"containers"`
	}
	if json.Unmarshal(raw, &bundle) != nil {
		return "", ErrInvalid
	}

	var selected, preferred json.RawMessage

	count := 0

	for _, c := range bundle.Containers {
		if len(c.AWG.Last) == 0 {
			continue
		}

		if c.Name == bundle.Default && bundle.Default != "" {
			if preferred != nil {
				return "", ErrInvalid
			}

			preferred = c.AWG.Last
		}

		count++
		selected = c.AWG.Last
	}

	if preferred != nil {
		return awgClient(preferred)
	}

	if count != 1 {
		return "", ErrInvalid
	}

	return awgClient(selected)
}

func awgClient(last json.RawMessage) (string, error) {
	if len(last) == 0 {
		return "", ErrInvalid
	}

	if last[0] == '"' {
		var s string
		if json.Unmarshal(last, &s) != nil {
			return "", ErrInvalid
		}

		last = []byte(s)
	}

	var client struct {
		Config string          `json:"config"`
		MTU    json.RawMessage `json:"mtu"`
	}
	if json.Unmarshal(last, &client) != nil || client.Config == "" {
		return "", ErrInvalid
	}

	mtu := strings.Trim(string(client.MTU), "\"")
	if mtu == "" || mtu == "null" {
		return client.Config, nil
	}
	// The native export stores MTU separately unless the .conf specifies it.
	pos := 0

	for row := range strings.SplitAfterSeq(client.Config, "\n") {
		line, _, _ := strings.Cut(row, "#")

		key, _, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "mtu") {
			return client.Config, nil
		}

		if strings.EqualFold(strings.TrimSpace(line), "[Peer]") {
			n, err := strconv.ParseUint(mtu, 10, 16)
			if err != nil {
				return "", ErrInvalid
			}

			return client.Config[:pos] + "MTU = " + strconv.Itoa(int(n)) + "\n" + client.Config[pos:], nil
		}

		pos += len(row)
	}

	return "", ErrInvalid
}
