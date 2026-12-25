package syncwire

import (
	"bytes"
	"encoding/binary"
	"maps"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestSectionFrames(t *testing.T) {
	var buf bytes.Buffer
	body := strings.Repeat("a\x00b", 34000)
	want := map[string]string{domain.RouteHash(body): body}
	if err := WriteSections(&buf, want); err != nil {
		t.Fatal(err)
	}
	frames := buf.String()
	buf.WriteString("{}")
	if got, err := ReadSections(&buf); err != nil || !maps.Equal(got, want) || buf.String() != "{}" {
		t.Fatal("frame boundary", err)
	}
	for _, bad := range []string{frames[:9], frames[:len(frames)-1], string(binary.LittleEndian.AppendUint64(nil, 1))} {
		if _, err := ReadSections(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid frame")
		}
	}
}

func TestSectionOwnership(t *testing.T) {
	want := map[string]string{}
	for _, body := range []string{"a", strings.Repeat("x\x00\xff", 100000), strings.Repeat("ab", domain.MaxRouteSectionBytes/2)} {
		want[domain.RouteHash(body)] = body
	}
	var buf bytes.Buffer
	if err := WriteSections(&buf, want); err != nil {
		t.Fatal(err)
	}
	input := buf.Bytes()
	got, err := ReadSections(&buf)
	clear(input)
	if err != nil || !maps.Equal(got, want) {
		t.Fatal("frame alias", err)
	}
}
