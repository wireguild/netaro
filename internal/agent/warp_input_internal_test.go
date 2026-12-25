package agent

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestWarpKeyInputRoundTrip(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{})
	key := bytes.Repeat([]byte{7}, 32)
	encode := base64.StdEncoding.EncodeToString
	for _, bad := range []string{encode(key[:31]), encode(append(bytes.Clone(key), 7)), strings.Repeat(" ", 128)} {
		if err := a.ImportWarp(fixtureMyexitID, strings.NewReader(bad)); err == nil {
			t.Fatal("expected invalid key error")
		}
	}
	check(t, a.ImportWarp(fixtureMyexitID, strings.NewReader(encode(key)+"\n")))
	host := hostRuntime{n: a}
	loaded, err := host.key(scopedKey(fixtureMyexitID, "warp"), 1, false)
	check(t, err)
	if !bytes.Equal(loaded.Bytes(), key) {
		t.Fatal("key changed during import")
	}
}
