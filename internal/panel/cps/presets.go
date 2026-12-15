// Package cps validates and applies panel packet presets.
package cps

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
)

const maxCPSPacketBytes = 1400

const (
	presetICloud = "icloud"
	presetNone   = "none"
	presetCustom = "custom"

	legacyCPSInherit = "inherit"
	legacyCPSAmnezia = "amnezia"
)

var cpsI1 = map[string]string{ //nolint:gochecknoglobals // Share the immutable packet templates to avoid rebuilding them per client.
	presetICloud: "<r 2><b 0x818000010001000000010669636c6f756403636f6d0000010001c00c000100010000><r 2><b 0x000411fd900a00002904d0000000000000>",
	"stun":       "<b 0x000100442112a442><r 12><b 0x00060009><rc 4><b 0x3a><rc 4><b 0x000000><b 0x802a0008><r 8><b 0x00240004><r 4><b 0x00080014><r 20><b 0x80280004><r 4>",
	"quic":       "<b 0xc30000000108><r 8><b 0x0000449e><r 1182>",
	"dns":        "<r 2><b 0x010000010000000000010c><rc 12><b 0x03636f6d000001000100002904d0000000000053000c004f" + strings.Repeat("00", 79) + ">",
	"sip": cpsBytes("INVITE sip:") + "<rd 10>" + cpsBytes("@") + "<rc 8>" + cpsBytes(".com SIP/2.0\r\n") +
		cpsBytes("Via: SIP/2.0/UDP 192.168.1.") + "<rd 2>" + cpsBytes(":5060;branch=z9hG4bK") + "<rc 16>" +
		cpsBytes("\r\nMax-Forwards: 70\r\nFrom: <sip:") + "<rd 10>" + cpsBytes("@") + "<rc 8>" +
		cpsBytes(".com>;tag=") + "<rc 10>" + cpsBytes("\r\nTo: <sip:") + "<rd 10>" + cpsBytes("@") + "<rc 8>" +
		cpsBytes(".com>\r\nCall-ID: ") + "<rc 24>" + cpsBytes("\r\nCSeq: 1 INVITE\r\nContact: <sip:") + "<rd 10>" +
		cpsBytes("@192.168.1.") + "<rd 2>" + cpsBytes(":5060>\r\nContent-Length: 0\r\n\r\n"),
	presetNone: "",
}

// ValidationError identifies the field and message for an invalid CPS setting.
type ValidationError struct {
	Label, Field string
	Params       data.Object
}

// Error returns the validation message label.
func (e ValidationError) Error() string { return e.Label }

// Keys returns the supported CPS configuration fields in order.
func Keys() []string { return []string{"I1", "I2", "I3", "I4", "I5"} }

// Catalog returns the built-in CPS presets, their field values, and their packet sizes.
func Catalog() []data.Object {
	out := make([]data.Object, 0, len(cpsOrder()))

	for _, id := range cpsOrder() {
		values := cpsValues(id)
		sizes := data.Object{}

		if values["I1"] != "" {
			n, err := cpsPacketSize(values["I1"], "I1")
			if err != nil {
				panic(fmt.Sprintf("invalid CPS preset %s: %v", id, err))
			}

			sizes["I1"] = n
		}

		out = append(out, data.Object{"id": id, "values": values, "sizes": sizes})
	}

	return out
}

// Match returns the matching preset ID, or nil when the configuration does not match a
// built-in preset.
func Match(config *config.Config) any {
	if config == nil {
		return nil
	}

	for _, k := range Keys()[1:] {
		if strings.TrimSpace(config.Get(k)) != "" {
			return nil
		}
	}

	one := strings.Join(strings.Fields(config.Get("I1")), " ")
	for _, id := range cpsOrder() {
		if cpsI1[id] == one {
			return id
		}
	}

	return nil
}

// ServerValues returns the configured CPS fields. A nil configuration yields empty values.
func ServerValues(config *config.Config) data.Object {
	out := data.Object{}
	for _, k := range Keys() {
		out[k] = ""
		if config != nil {
			out[k] = config.Get(k)
		}
	}

	return out
}

// Overrides resolves a stored CPS entry to its client configuration values.
func Overrides(entry data.Object) map[string]string {
	preset := data.String(entry["preset"])
	if preset == "off" {
		preset = presetNone
	}

	if preset == legacyCPSAmnezia {
		preset = presetICloud
	}

	if preset == presetCustom {
		values := data.Map(entry["values"])

		out := map[string]string{}
		for _, k := range Keys() {
			out[k] = data.String(values[k])
		}

		return out
	}

	return cpsValues(preset)
}

// Entry validates and normalizes a client CPS selection. It returns nil for server
// inheritance.
func Entry(preset string, values any) (data.Object, error) {
	switch preset {
	case "", legacyCPSInherit, "server":
		return nil, nil
	case presetCustom:
		obj := data.Map(values)
		if values != nil && obj == nil {
			return nil, invalid("err.bad_value", "values")
		}

		out := data.Object{}

		for _, key := range Keys() {
			if v := obj[key]; v != nil {
				if _, ok := v.(string); !ok {
					return nil, invalid("err.bad_value", key)
				}
			}

			value := strings.Join(strings.Fields(data.String(obj[key])), " ")
			if _, err := cpsPacketSize(value, key); err != nil {
				return nil, err
			}

			out[key] = value
		}

		return data.Object{"preset": presetCustom, "values": out}, nil
	case "off":
		preset = presetNone
	case legacyCPSAmnezia:
		preset = presetICloud
	}

	if _, ok := cpsI1[preset]; !ok {
		return nil, invalid("err.bad_value", "preset")
	}

	return data.Object{"preset": preset}, nil
}

func invalid(label, field string) ValidationError { return ValidationError{Label: label, Field: field} }

func cpsOrder() []string { return []string{presetICloud, "stun", "quic", "dns", "sip", presetNone} }

func cpsValues(preset string) map[string]string {
	value, ok := cpsI1[preset]
	if !ok {
		return nil
	}

	return map[string]string{"I1": value, "I2": "", "I3": "", "I4": "", "I5": ""}
}

func cpsPacketSize(raw, key string) (int, error) {
	fail := func(label, tag string) (int, error) {
		return 0, ValidationError{Label: label, Field: key, Params: data.Object{"key": key, "tag": tag}}
	}
	n := 0

	for s := strings.TrimSpace(raw); s != ""; s = strings.TrimSpace(s) {
		head, rest, found := strings.Cut(s, ">")
		if !found || !strings.HasPrefix(head, "<") || strings.Contains(head[1:], "<") {
			return fail("srv.cps_text", "")
		}

		parts := strings.Fields(head[1:])
		if len(parts) == 0 {
			return fail("srv.cps_text", "")
		}

		tag := strings.ToLower(parts[0])
		switch tag {
		case "b":
			if len(parts) != 2 || !strings.HasPrefix(parts[1], "0x") || len(parts[1]) <= 2 {
				return fail("srv.cps_hex", "")
			}

			b, err := hex.DecodeString(parts[1][2:])
			if err != nil {
				return fail("srv.cps_hex", "")
			}

			n += len(b)
		case "t":
			if len(parts) != 1 {
				return fail("srv.cps_num", "<t>")
			}

			n += 4
		case "r", "rc", "rd":
			if len(parts) != 2 || strings.HasPrefix(parts[1], "+") {
				return fail("srv.cps_num", "<"+tag+">")
			}

			size, err := strconv.Atoi(parts[1])
			if err != nil || size < 1 || size > maxCPSPacketBytes {
				return fail("srv.cps_num", "<"+tag+">")
			}

			n += size
		case "c", "d", "ds", "dz":
			return fail("srv.cps_unsupported", "<"+tag+">")
		default:
			return fail("srv.cps_tag", "<"+tag+">")
		}

		s = rest
	}

	if n > maxCPSPacketBytes {
		return 0, ValidationError{Label: "srv.cps_size", Field: key, Params: data.Object{"key": key, "size": n, "max": maxCPSPacketBytes}}
	}

	return n, nil
}

func cpsBytes(value string) string { return "<b 0x" + hex.EncodeToString([]byte(value)) + ">" }
