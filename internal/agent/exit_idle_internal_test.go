package agent

import (
	"fmt"
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func TestAWGExitIdle(t *testing.T) {
	a := freshAgent(t, nodestore.Invitation{ID: uuid.MustParse("018f0000-0000-7000-8000-ad70fa7e0916"), Epoch: 1})
	index := 7
	owner := a.Link.ID.String()
	w := newGateway(hostRuntime{n: a, execute: func(_, tool string, args ...string) (string, error) {
		if tool != "ip" {
			t.Fatalf("unexpected %s", tool)
		}
		return fmt.Sprintf(`[{"ifname":%q,"ifindex":%d,"ifalias":"netaro:%s:018f0000-0000-7000-8000-1f3055ba62bd","flags":["UP"],"addr_info":[{"local":"10.1.1.2","prefixlen":32}]}]`, iface(uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd")), index, owner), nil
	}})
	v := domain.Resource{ID: uuid.MustParse("018f0000-0000-7000-8000-1f3055ba62bd"), Kind: domain.ExitAWG, Address: "10.1.1.2/32", Generation: 1}
	now := time.Now()
	calls := 0
	fail := false
	full := func() (domain.Status, error) {
		calls++
		if fail {
			return domain.Status{}, domain.ErrInvalid
		}
		return domain.Status{PublicKey: "key"}, nil
	}
	verify := func(want int) {
		t.Helper()
		st, err := w.checkAWGExit(v, now, full)
		if calls != want || (err != nil) != fail || !fail && st.PublicKey != "key" {
			t.Fatalf("calls=%d want %d, status=%+v err=%v", calls, want, st, err)
		}
	}
	verify(1)
	for range 29 {
		now = now.Add(time.Second)
		verify(1)
	}
	now = now.Add(time.Second)
	verify(2)
	index++
	verify(3)
	v.Generation++
	verify(4)
	v.Endpoint = "192.0.2.1:1234"
	verify(5)
	owner = "foreign"
	fail = true
	verify(6)
	owner = a.Link.ID.String()
	fail = false
	verify(7)
	verify(7)
}
