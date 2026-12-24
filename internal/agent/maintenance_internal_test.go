package agent

import (
	"encoding/base64"
	"testing"

	"github.com/wireguild/netaro/internal/syncwire"
)

func TestWarpJobReceipt(t *testing.T) {
	_, aa := pair(t, 100)
	a := aa[0]
	s, _, err := a.Target()
	if err != nil {
		t.Fatal(err)
	}
	j := syncwire.Job{ID: "import", Kind: syncwire.ActionWarp, Target: "myexit", Generation: s.Revision, Input: []byte(base64.StdEncoding.EncodeToString(make([]byte, 32)))}
	for range 2 {
		receipt, e := a.perform(j, recorded{})
		if e != nil || receipt.Input != nil || receipt.Result != syncwire.JobDone {
			t.Fatal("import or replay failed", e)
		}
		j.Input = nil
	}
}
