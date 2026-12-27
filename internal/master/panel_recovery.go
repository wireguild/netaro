package master

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

const panelPageSize = 15

type panelCandidate struct {
	id    uuid.UUID
	label string
}

type panelMenu struct {
	users     []panelCandidate
	revisions map[uuid.UUID]int
	gateway   uuid.UUID
}

// Read the shared directory once. Do not retain profile snapshots or hold a
// database transaction while the administrator searches for an account.
func (n *Master) panelCandidates(ctx context.Context) (panelMenu, error) {
	views, err := n.loadViews(ctx, viewOptions{accounts: true, shared: true})
	if err != nil || len(views) == 0 {
		return panelMenu{}, err
	}

	menu := panelMenu{gateway: views[0].ID, revisions: make(map[uuid.UUID]int)}
	now := time.Now().Unix()
	counts := make(map[uuid.UUID]int)

	for _, g := range views {
		menu.revisions[g.ID] = g.Revision
		for _, p := range g.Items {
			if p.Address != "" && p.Exportable(g.index, now) && g.index[p.Instance].IsTunnel() {
				counts[p.Owner]++
			}
		}
	}

	for _, a := range views[0].Accounts {
		if a.PanelAccess || counts[a.User] == 0 {
			continue
		}

		label := fmt.Sprintf("%q  %s  (VPN profiles: %d)", a.Name, a.User, counts[a.User])
		menu.users = append(menu.users, panelCandidate{id: a.User, label: label})
		delete(counts, a.User)
	}

	return menu, nil
}

func filterPanelUsers(users []panelCandidate, query string) []panelCandidate {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return users
	}

	var found []panelCandidate

	for _, user := range users {
		if strings.Contains(strings.ToLower(user.label), query) {
			found = append(found, user)
		}
	}

	return found
}

func (m panelMenu) selectUser(in io.Reader, out io.Writer) (panelCandidate, error) {
	reader := bufio.NewScanner(in)

	users, start := m.users, 0
	for {
		end := min(len(users), start+panelPageSize)
		for i := start; i < end; i++ {
			if _, err := fmt.Fprintf(out, "  %d  %s\n", i+1, users[i].label); err != nil {
				return panelCandidate{}, err
			}
		}

		if _, err := fmt.Fprintf(out, "Matches: %d | /name or /ID to search, / to reset, n/p for next/previous, 0 to cancel\nUser number: ", len(users)); err != nil {
			return panelCandidate{}, err
		}

		if !reader.Scan() {
			return panelCandidate{}, reader.Err()
		}

		answer := strings.TrimSpace(reader.Text())
		switch {
		case answer == "" || answer == "0":
			return panelCandidate{}, nil
		case strings.HasPrefix(answer, "/"):
			users, start = filterPanelUsers(m.users, answer[1:]), 0
		case answer == "n" && end < len(users):
			start = end
		case answer == "p" && start > 0:
			start -= panelPageSize
		default:
			index, err := strconv.Atoi(answer)
			if err != nil || index <= start || index > end {
				continue
			}

			user := users[index-1]
			if _, err = fmt.Fprintf(out, "Allow all current and future VPN profiles of %s on every gateway to reach the admin panel? [y/N] ", user.label); err != nil {
				return panelCandidate{}, err
			}

			if !reader.Scan() {
				return panelCandidate{}, reader.Err()
			}

			confirm := strings.TrimSpace(reader.Text())
			if strings.EqualFold(confirm, "y") || strings.EqualFold(confirm, "yes") {
				return user, nil
			}

			return panelCandidate{}, nil
		}
	}
}

func (n *Master) RestorePanelAccess(ctx context.Context, in io.Reader, out io.Writer) error {
	menu, err := n.panelCandidates(ctx)
	if err != nil {
		return err
	}

	if len(menu.users) == 0 {
		_, err = fmt.Fprintln(out, "No users with active VPN profiles need panel access.")
		return err
	}

	user, err := menu.selectUser(in, out)
	if err != nil || user.id == uuid.Nil() {
		return err
	}

	if err = ctx.Err(); err != nil {
		return err
	}

	grant := Change{
		Action: setPanelAccess, Gateway: menu.gateway, Revision: menu.revisions[menu.gateway], accessRevisions: menu.revisions,
		Resource: domain.Resource{ID: user.id, ProfileConfig: domain.ProfileConfig{PanelAccess: true}},
	}
	if err = n.changeContext(ctx, grant); err != nil {
		return err
	}

	_, err = fmt.Fprintln(out, "Access saved. Wait for gateway sync, then sign in with your admin credentials.")

	return err
}
