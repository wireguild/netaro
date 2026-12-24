package master

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"strconv"
	"strings"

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
		if entries, e := fetch(key); e == nil {
			return entries, nil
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
	var out strings.Builder

	add := func(entry string) error {
		p, e := netip.ParsePrefix(entry)
		if e != nil || provider == feedCountry4 && !p.Addr().Is4() || provider == feedCountry6 && !p.Addr().Is6() {
			return domain.ErrInvalid
		}

		out.WriteString(entry)
		out.WriteByte('\n')

		return nil
	}

	if provider == feedCountry4 || provider == feedCountry6 {
		reader := bufio.NewReader(input)
		for {
			line, err := reader.ReadString('\n')
			if err != nil && err != io.EOF {
				return "", listDownloadError(err)
			}

			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" && add(line) != nil {
				return "", domain.ErrInvalid
			}

			if err == io.EOF {
				break
			}
		}
	} else {
		dec := json.NewDecoder(input)
		if err := prefixObject(dec, provider, add); err != nil {
			return "", err
		}

		if _, err := dec.Token(); err != io.EOF {
			return "", domain.ErrInvalid
		}
	}

	return listEntries(out.String())
}

const prefixFamilies = "families"

// Descend only into known provider objects. Decode one prefix row at a time.
func prefixObject(dec *json.Decoder, kind string, add func(string) error) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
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
		case kind == prefixFamilies && (field == "ipv4" || field == "ipv6"):
			err = prefixRows(dec, kind, add)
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

func prefixRows(dec *json.Decoder, kind string, add func(string) error) error {
	start, err := dec.Token()
	if err != nil || start != json.Delim('[') {
		return domain.ErrInvalid
	}

	for dec.More() {
		if kind == prefixFamilies {
			var entry string
			if err := dec.Decode(&entry); err != nil {
				return err
			}

			if err := add(entry); err != nil {
				return err
			}

			continue
		}

		var row struct{ Prefix, IPv4Prefix, IPv6Prefix string }
		if err := dec.Decode(&row); err != nil {
			return err
		}

		if kind == "backupData" {
			if err := add(row.Prefix); err != nil {
				return err
			}

			continue
		}

		for _, entry := range []string{row.IPv4Prefix, row.IPv6Prefix} {
			if entry != "" && add(entry) != nil {
				return domain.ErrInvalid
			}
		}
	}

	_, err = dec.Token()

	return err
}
