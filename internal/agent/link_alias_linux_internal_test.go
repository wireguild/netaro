//go:build linux

package agent

import (
	"errors"
	"os"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
)

func TestLiveInterfaceIdentity(t *testing.T) {
	if os.Getenv("NETARO_ISOLATED") != "yes" {
		t.Skip("requires disposable Linux")
	}
	w := hostRuntime{n: freshAgent(t, nodestore.Invitation{ID: fixtureGwID, Epoch: 1})}
	id := fixtureAwgID
	name := iface(id)
	if _, exists, ok := linkAlias(name); !ok || exists {
		t.Fatal("unexpected interface before creation")
	}
	_, err := runTool("", "ip", "link", "add", name, "type", "dummy")
	check(t, err)
	defer runTool("", "ip", "link", "del", name)

	for _, alias := range []string{"foreign", "netaro:" + w.n.Link.ID.String() + ":" + id.String(), "replaced"} {
		_, err = runTool("", "ip", "link", "set", name, "alias", alias)
		check(t, err)
		if got, exists, ok := linkAlias(name); !ok || !exists || got != alias {
			t.Fatal(got, exists, ok)
		}
		owned, e := w.owned(id)
		if alias == "foreign" || alias == "replaced" {
			if owned || !errors.Is(e, errForeignInterface) {
				t.Fatal("foreign interface accepted", e)
			}
		} else if !owned || e != nil {
			t.Fatal("owned interface rejected", e)
		}
	}
}
