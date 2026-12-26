package master

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestPanelMenuSearch(t *testing.T) {
	var menu panelMenu
	for i := range 101 {
		id := domain.NewID()
		menu.users = append(menu.users, panelCandidate{id: id, label: fmt.Sprintf("Клиент-%03d %s", i, id)})
	}
	for input, want := range map[string]int{
		"n\n16\ny\n":            15,
		"n\np\n1\ny\n":          0,
		"/клиент-100\n1\nyes\n": 100,
		"/absent\n/" + menu.users[82].id.String() + "\n1\ny\n": 82,
		"/клиент-100\n/\n2\ny\n":                               1,
		"16\n0\n":                                              -1,
		"1\nn\n":                                               -1,
	} {
		var out strings.Builder
		user, err := menu.selectUser(strings.NewReader(input), &out)
		if err != nil || want < 0 && user.label != "" || want >= 0 && user != menu.users[want] {
			t.Fatalf("input %q: %v %v", input, user, err)
		}
		if strings.Contains(out.String(), "Клиент-060") {
			t.Fatal("unrequested page displayed")
		}
	}
}
