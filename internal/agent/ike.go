package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func (n *Agent) ikeFiles(v domain.LinkSpec, profiles []domain.PeerSpec, client bool) (map[string]string, error) {
	ca, e := n.issue(v, namedKey("@ca"), 1)
	if e != nil {
		return nil, e
	}

	files := map[string]string{"x509ca/ca.pem": ca.crt()}
	id := namedKey(serverSubject)
	generation := 1

	if client {
		id = entityKey(profiles[0].ID)
		generation = profiles[0].KeyGeneration
	}

	local, e := n.issue(v, id, generation)
	if e != nil {
		return nil, e
	}

	files["x509/local.pem"] = local.crt()
	files["private/key.pem"] = local.private()

	var connections, pools strings.Builder

	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID.Compare(profiles[j].ID) < 0 })

	for _, p := range profiles {
		label := iface(p.ID)
		localID, remoteID := v.Endpoint, "CN="+p.Email()
		settings := "local_addrs = %any\n pools = " + label
		selectors := strings.Join(domain.RoutesFor(p.Address6), ",")
		child := "local_ts = " + selectors + "\n remote_ts = dynamic\n if_id_in = " + domain.TableID(v.ID) + "\n if_id_out = " + domain.TableID(v.ID)

		if client {
			localID, remoteID = remoteID, localID

			vips := "0.0.0.0"
			if p.Address6 != "" {
				vips += ",::"
			}

			settings = "remote_addrs = " + v.Endpoint + "\n vips = " + vips + "\n encap = yes"

			child = "local_ts = dynamic\n remote_ts = " + selectors
		} else {
			fmt.Fprintf(&pools, "%s {\n addrs = %s/32\n}\n", label, p.Address)

			if p.Address6 != "" {
				settings += "," + label + "v6"
				fmt.Fprintf(&pools, "%sv6 {\n addrs = %s/128\n}\n", label, p.Address6)
			}
		}

		fmt.Fprintf(&connections, `%s {
 version = 2
 proposals = aes256gcm16-prfsha384-ecp384
 %s
 mobike = yes
 local {
  auth = pubkey
  id = "%s"
  certs = local.pem
 }
 remote {
  auth = pubkey
  id = "%s"
  cacerts = ca.pem
 }
 children {
  %s {
   esp_proposals = aes256gcm16-ecp384
   %s
  }
 }
}
`, label, settings, localID, remoteID, label, child)
	}

	files["swanctl.conf"] = "connections {\n" + connections.String() + "}\npools {\n" + pools.String() + "}\n"
	if !client {
		files["x509crl/revoked.pem"], e = n.crl(v)
	}

	return files, e
}

func (w *vpnEngine) ikeEnsure(v domain.LinkSpec, profiles []domain.PeerSpec) (err error) {
	for _, p := range profiles {
		if _, err := w.n.issue(v, entityKey(p.ID), p.KeyGeneration); err != nil {
			return err
		}
	}

	files, e := w.n.ikeFiles(v, profiles, false)
	if e != nil {
		return e
	}

	name := iface(v.ID)

	active, e := w.running(v.ID)
	if e != nil {
		return e
	}

	if !active {
		if e = w.checkLink(v, domain.LinkSpec{}); e != nil {
			return e
		}
	}

	ok, e := w.owned(v.ID)
	if e != nil {
		return e
	}

	if !ok {
		if _, e = w.local("", "ip", "link", "add", name, "type", "xfrm", "if_id", domain.TableID(v.ID)); e != nil {
			return errors.New("XFRM interface unavailable")
		}

		if _, e = w.local("", "ip", "link", "set", name, "alias", "netaro:"+w.n.Link.ID.String()+":"+v.ID.String()); e != nil {
			_, _ = w.local("", "ip", "link", "del", name)
			return e
		}
	}

	if e = w.setLinkAddresses(v, name); e != nil {
		return e
	}

	if _, e = w.local("", "ip", "link", "set", name, "up"); e != nil {
		return e
	}

	if !active {
		if e = w.startDaemon(v, `printf '\ncharon {\n install_routes = no\n}\n' >>/etc/strongswan.conf; exec /usr/lib/strongswan/charon`); e != nil {
			return e
		}

		defer w.cleanupFailedStart(v.ID, &err)
	}

	for path, raw := range files {
		if e = w.mountFile(v.ID, "/etc/swanctl/"+path, raw); e != nil {
			return e
		}
	}

	for range 20 {
		if _, e = runTool("", "docker", "exec", w.container(v.ID), "swanctl", "--load-all", "--clear", "--noprompt"); e == nil {
			return nil
		}

		time.Sleep(50 * time.Millisecond)
	}

	return e
}

func (w *vpnEngine) ikeRemove(p domain.PeerSpec) error {
	active, e := w.running(p.Instance)
	if e != nil || !active {
		return e
	}

	name := w.container(p.Instance)

	s, _, e := w.n.Target()
	if e != nil {
		return e
	}

	var (
		remaining []domain.PeerSpec
		server    domain.Resource
	)

	for _, item := range s.Items {
		if item.ID == p.Instance {
			server = item
		}

		if item.Instance == p.Instance && item.ID != p.ID && !item.Disabled {
			remaining = append(remaining, item.Peer())
		}
	}

	if len(remaining) == 0 || server.ID == uuid.Nil() {
		return w.stopContainer(p.Instance)
	}

	files, e := w.n.ikeFiles(server.Link(), remaining, false)
	if e != nil {
		return e
	}

	if e = w.mountFile(p.Instance, "/etc/swanctl/swanctl.conf", files["swanctl.conf"]); e != nil {
		return e
	}

	if _, e = runTool("", "docker", "exec", name, "swanctl", "--load-conns"); e != nil {
		return w.stopContainer(p.Instance)
	}

	_, _ = runTool("", "docker", "exec", name, "swanctl", "--terminate", "--ike", iface(p.ID), "--force")

	state, e := dockerRead(context.Background(), name, "swanctl", "--list-sas", "--ike", iface(p.ID))
	if e != nil || strings.Contains(state, iface(p.ID)) {
		return w.stopContainer(p.Instance)
	}

	return nil
}
