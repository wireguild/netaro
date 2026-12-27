package routelist

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"strings"
	"testing"
)

func TestFeeds(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("SRS\x01")
	w := zlib.NewWriter(&buf)
	if _, err := w.Write([]byte{1, 0, 6, 1, 0, 0, 0, 0, 0, 0, 0, 1, 4, 8, 8, 8, 0, 4, 8, 8, 8, 255, 255, 0}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(buf.String()+buf.String(), "srs", ""); err == nil {
		t.Fatal("silently ignored the second SRS file")
	}
	for _, v := range []struct {
		data string
		kind string
		tag  string
		want string
	}{
		{buf.String(), "srs", "", "8.8.8.0/24\n"},
		{"\x0a\x0e\x0a\x02US\x12\x08\x0a\x04\x08\x08\x08\x08\x10\x18", "geoip", "us", "8.8.8.0/24\n"},
		{"\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org", "geosite", "US", "example.org\n"},
	} {
		got, err := Decode(v.data, v.kind, v.tag)
		if err != nil || got != v.want {
			t.Fatal(v.kind, got, err)
		}
		for _, raw := range []string{"", v.data[:len(v.data)-1]} {
			if _, err = Decode(raw, v.kind, v.tag); err == nil {
				t.Fatal("truncated", v.kind)
			}
		}
	}
}

func TestGeoSitePreservePatterns(t *testing.T) {
	for kind, prefix := range []string{"keyword:", "regexp:", "domain:"} {
		if got, err := Decode("\x0a\x15\x0a\x02US\x12\x0f\x08"+string(byte(kind))+"\x12\x0bexample.org", "geosite", "US"); err != nil || got != prefix+"example.org\n" {
			t.Fatal("pattern treated as an exact domain", kind)
		}
	}
}

func TestNumericGeoSiteExactName(t *testing.T) {
	for _, name := range []string{"8.8.8.8", "8.8.8.8.", "123.456", "123", "1-2.345", "printer", "printer."} {
		field := func(tag byte, s string) string {
			return string(binary.AppendUvarint([]byte{tag}, uint64(len(s)))) + s
		}
		feed := field(10, field(10, "US")+field(18, "\x08\x03"+field(18, name)))
		got, err := Decode(feed, "geosite", "US")
		if err != nil || got != "exact:"+strings.TrimSuffix(name, ".")+"\n" {
			t.Errorf("exact name %q decoded as %q, err=%v", name, got, err)
		}
	}
}

func TestGeoSiteDomainLength(t *testing.T) {
	// 253 bytes of labels and dots. The "domain:" selector is not part of the name.
	name := strings.Repeat(strings.Repeat("x", 63)+".", 3) + strings.Repeat("a", 61)
	for _, extra := range []string{"", "a"} {
		value := name + extra
		field := func(tag byte, text string) string {
			return string(binary.AppendUvarint([]byte{tag}, uint64(len(text)))) + text
		}
		feed := field(10, field(10, "US")+field(18, "\x08\x02"+field(18, value)))
		got, err := Decode(feed, "geosite", "US")
		if extra == "" && (err != nil || got != "domain:"+name+"\n") || extra != "" && err == nil {
			t.Errorf("%d-byte name: got %q, err %v", len(value), got, err)
		}
	}
}

func TestGeoAttribute(t *testing.T) {
	const site = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	const ip = "\x0a\x0e\x0a\x02US\x12\x08\x0a\x04\x08\x08\x08\x08\x10\x18"
	for format, data := range map[string]string{"geosite": site, "geoip": ip} {
		if got, err := Decode(data, format, "US@"); err == nil {
			t.Errorf("%s expanded empty attribute to %q", format, got)
		}
	}
	const tagged = "\x0a\x1b\x0a\x02US\x12\x15\x08\x03\x12\x0bexample.org\x1a\x04\x0a\x02us"
	if got, err := Decode(tagged, "geosite", "US@US"); err != nil || got != "example.org\n" {
		t.Errorf("valid attribute returned %q, err %v", got, err)
	}
}

func TestGeoMalformedFieldType(t *testing.T) {
	const site = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	// A length-delimited field cannot supply the numeric GeoSite match type.
	const malformed = "\x0a\x15\x0a\x02US\x12\x0f\x0a\x00\x12\x0bexample.org"
	if got, err := Decode(site+malformed, "geosite", "US"); err == nil || got != "" {
		t.Errorf("accepted a partial feed: %q, err=%v", got, err)
	}
}

func TestGeoExactCannotDisappearFromList(t *testing.T) {
	const site = "\x0a\x15\x0a\x02US\x12\x0f\x08\x03\x12\x0bexample.org"
	for _, invalid := range []string{
		strings.Replace(site, "example.org", "!xample.org", 1),
		"\x0a\x0b\x0a\x02US\x12\x05\x08\x03\x12\x01.",
	} {
		if got, err := Decode(site+invalid, "geosite", "US"); err == nil || got != "" {
			t.Errorf("accepted exact name ignored by list reader: %q, err=%v", got, err)
		}
	}
}

func TestGeoKeywordEncoding(t *testing.T) {
	const raw = "\x0a\x0b\x0a\x02US\x12\x05\x08\x00\x12\x01"
	if got, err := Decode(raw+"\xff", "geosite", "US"); err == nil || got != "" {
		t.Errorf("invalid UTF-8 would change in the JSON list response: %q, err=%v", got, err)
	}
}

func TestGeoLateCategory(t *testing.T) {
	const raw = "\x0a\x15\x12\x0f\x08\x03\x12\x0bexample.org\x0a\x02US"
	if got, err := Decode(raw, "geosite", "us"); err != nil || got != "example.org\n" {
		t.Fatal(got, err)
	}
}
