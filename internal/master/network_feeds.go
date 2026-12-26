package master

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/boundedjson"
	"github.com/wireguild/netaro/internal/domain"
)

const (
	feedCountry   = "country"
	feedCountry4  = "country4"
	feedCountry6  = "country6"
	feedASN       = "asn"
	feedASNBackup = "asnBackup"
)

func validNetworkSource(kind, value string) bool {
	if kind == feedCountry {
		return len(value) == 2 && value[0] >= 'a' && value[0] <= 'z' && value[1] >= 'a' && value[1] <= 'z'
	}

	n, err := strconv.ParseUint(value, 10, 32)

	return kind == feedASN && err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}

func (n *Master) fetchNetworks(ctx context.Context, kind, value string) (string, error) {
	if !validNetworkSource(kind, value) {
		return "", domain.ErrInvalid
	}

	p, err := n.providers(ctx)
	if err != nil {
		return "", err
	}

	token := "{asn}"
	if kind == feedCountry {
		token = "{cc}"
	}

	fetch := func(provider string) (string, error) {
		address := strings.ReplaceAll(p.Addresses[provider], token, value)
		return n.fetchFeed(ctx, address, provider)
	}
	for _, key := range []string{kind, kind + "Backup"} {
		if entries, e := fetch(key); e == nil || key == feedASNBackup {
			return entries, e
		}
	}

	if kind == feedCountry {
		v4, e := fetch(feedCountry4)
		if e != nil {
			return "", e
		}

		v6, e := fetch(feedCountry6)
		if e != nil {
			return "", e
		}

		return listEntries(v4 + "\n" + v6)
	}

	return "", domain.ErrInvalid
}

func readNetworkEntries(input io.Reader, provider string) (string, error) {
	return readNetworkFeed(input, provider, listBudget())
}

func readNetworkFeed(input io.Reader, provider string, limit int64) (string, error) {
	bounded := &io.LimitedReader{R: input, N: limit + 1}

	var out listSink

	add := func(entry string, bits int) error {
		p, e := netip.ParsePrefix(entry)
		if e != nil || bits != 0 && p.Addr().BitLen() != bits {
			return domain.ErrInvalid
		}

		return out.add(entry)
	}

	if provider == feedCountry4 || provider == feedCountry6 {
		bits := 32
		if provider == feedCountry6 {
			bits = 128
		}

		reader := bufio.NewReader(bounded)
		for {
			line, err := reader.ReadString('\n')
			if err != nil && err != io.EOF {
				return "", listDownloadError(err)
			}

			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" && add(line, bits) != nil {
				return "", domain.ErrInvalid
			}

			if err == io.EOF {
				break
			}
		}
	} else {
		dec := boundedjson.NewDecoder(bounded)
		if err := prefixObject(dec, provider, add); err != nil {
			return "", err
		}

		if _, err := dec.Token(); err != io.EOF {
			if err != nil {
				return "", err
			}

			return "", domain.ErrInvalid
		}
	}

	if bounded.N == 0 {
		return "", domain.ErrInvalid
	}

	return out.result()
}

const (
	prefixFamilies = "families"
	prefixIPv4     = "ipv4"
	prefixIPv6     = "ipv6"
)

// Descend only into known provider objects. Decode one prefix row at a time.
func prefixObject(dec *json.Decoder, kind string, add func(string, int) error) error {
	start, err := dec.Token()
	if err != nil {
		return err
	}

	if start != json.Delim('{') {
		return domain.ErrInvalid
	}

	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}

		name, ok := key.(string)
		if !ok {
			return domain.ErrInvalid
		}

		field := strings.ToLower(name)
		switch {
		case kind == feedASNBackup && field == "data":
			err = prefixObject(dec, "backupData", add)
		case kind == prefixFamilies && (field == prefixIPv4 || field == prefixIPv6):
			err = prefixRows(dec, field, add)
		case field == "prefixes" && (kind == "" || kind == "backupData"):
			err = prefixRows(dec, kind, add)
		case field == "prefixes" && kind != feedASNBackup && kind != prefixFamilies:
			err = prefixObject(dec, prefixFamilies, add)
		default:
			var ignored json.RawMessage

			err = dec.Decode(&ignored)
		}

		if err != nil {
			return err
		}
	}

	_, err = dec.Token()

	return err
}

func prefixRows(dec *json.Decoder, kind string, add func(string, int) error) error {
	start, err := dec.Token()
	if err != nil {
		return err
	}

	if start != json.Delim('[') {
		return domain.ErrInvalid
	}

	for dec.More() {
		if kind == prefixIPv4 || kind == prefixIPv6 {
			bits := 32
			if kind == prefixIPv6 {
				bits = 128
			}

			var entry string
			if err := dec.Decode(&entry); err != nil {
				return err
			}

			if err := add(entry, bits); err != nil {
				return err
			}

			continue
		}

		var row struct{ Prefix, IPv4Prefix, IPv6Prefix string }
		if err := dec.Decode(&row); err != nil {
			return err
		}

		if kind == "backupData" {
			if err := add(row.Prefix, 0); err != nil {
				return err
			}

			continue
		}

		if row.IPv4Prefix == "" && row.IPv6Prefix == "" {
			return domain.ErrInvalid
		}

		if row.IPv4Prefix != "" && add(row.IPv4Prefix, 32) != nil || row.IPv6Prefix != "" && add(row.IPv6Prefix, 128) != nil {
			return domain.ErrInvalid
		}
	}

	_, err = dec.Token()

	return err
}
