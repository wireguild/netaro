package master

import (
	"context"
	"database/sql"
	"net/netip"
	"strconv"
	"strings"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func (n *Master) gatewayPanelPort(tx *sql.Tx, gateway uuid.UUID) (int, error) {
	if n.PanelPort == 0 {
		return 0, nil
	}

	var local bool
	if err := nodestore.IsLocalGateway(context.Background(), tx, gateway).Scan(&local); err != nil {
		return 0, err
	}

	if local {
		return n.PanelPort, nil
	}

	return 0, nil
}

// Choose ports inside the resource transaction and reuse them on a retried
// create. The agent still checks for sockets outside Netaro before applying.
func (n *Master) planListener(tx *sql.Tx, c Change, v *domain.Resource) error {
	if c.AutoPort && (!v.IsInstance() && !v.HasProfile() && v.Kind != domain.ExitWARP || v.IsIKE() || v.Port != 0) {
		return domain.ErrInvalid
	}

	if !c.AutoPort && !v.MappedUDP() && len(v.Fallbacks) == 0 {
		return nil
	}

	s, err := nodestore.ReadResources(tx, c.Gateway)
	if err != nil {
		return err
	}

	panelPort, err := n.gatewayPanelPort(tx, c.Gateway)
	if err != nil {
		return err
	}

	m := domain.NewPortManager(panelPort)

	for _, other := range s.Items {
		if other.ID == v.ID {
			if c.AutoPort && c.Action == domain.ActionCreate {
				v.Port = other.Port
			}

			if v.MappedUDP() && v.LocalPort == 0 {
				v.LocalPort = other.LocalPort
			}

			continue
		}

		if !m.Reserve(other) {
			return domain.ErrInvalid
		}
	}

	if c.AutoPort && v.Port == 0 {
		if !m.ReserveFallbacks(*v) {
			return domain.ErrInvalid
		}

		v.Port = m.Choose(*v, false)
	}

	if v.MappedUDP() && v.LocalPort == 0 {
		v.LocalPort = m.Choose(*v, true)
	}

	if !m.Reserve(*v) {
		return domain.ErrInvalid
	}

	return nil
}

func (n *Master) replaceListener(tx *sql.Tx, c Change, v *domain.Resource) error {
	if !v.IsInstance() || !v.Disabled {
		return domain.ErrInvalid
	}

	if v.KernelAWG != c.Resource.KernelAWG {
		if err := requireFeatures(tx, c.Gateway, syncwire.AWGSwitch); err != nil {
			return err
		}

		if !engineSupported(tx, c.Gateway, v.Kind, c.Resource.KernelAWG) {
			return domain.ErrInvalid
		}
	}

	c.Resource.HeaderVersion = v.HeaderVersion
	if c.awgForm == nil {
		c.Resource.AWGOptions = v.AWGOptions
	} else if c.awgForm("rotateheader") == "on" {
		if v.Kind != domain.KindAWG31 {
			return domain.ErrInvalid
		}

		c.Resource.HeaderVersion = max(1, v.HeaderVersion) + 1
	}

	v.ListenerConfig = c.Resource.ListenerConfig

	v.Fallbacks = c.Resource.Fallbacks
	if ip, err := netip.ParseAddr(v.Endpoint); err != nil || !domain.ValidEndpoint(ip, v.Endpoint) {
		return domain.ErrInvalid
	}

	return n.planListener(tx, c, v)
}

func (c *Change) ReadListenerForm(f func(string) string) error {
	port, err := strconv.Atoi(f(domain.PortField))
	if err != nil && f(domain.PortField) != "" {
		return domain.ErrInvalid
	}

	if raw := f("id"); raw != "" && !domain.ValidID(raw) {
		return domain.ErrInvalid
	}

	c.Resource = domain.Resource{ID: domain.LookupID(f("id")), Kind: f("kind"), Address: f(domain.AddressField), Address6: f("address6"), AssignedIP6: f("assigned6"), SNI: f("sni"), Target: f("target"), AssignedIP: f("assigned"), PublicKey: f("public"), Device: domain.LookupID(f("device")), Instance: domain.LookupID(f("instance")), Policy: domain.LookupID(f(domain.KindPolicy)), Endpoint: f("endpoint"), Port: port, Direct: f(domain.RouteDirect) == "on"}
	if c.Action != domain.ActionCreate && c.Action != ActionListener {
		return nil
	}

	if err := readClientOptions(&c.Resource.ListenerConfig, f); err != nil {
		return err
	}

	if f("awgsettings") == "on" {
		c.awgForm = f
		c.Resource.ReadAWGOptions(f)
	}

	c.Resource.KernelAWG = f("kernelawg") == "on"

	c.AutoPort = f("autoport") == "on"
	if c.AutoPort && f(domain.PortField) != "" {
		return domain.ErrInvalid
	}

	c.Resource.Listen = strings.TrimSpace(f("listen"))
	if f("localport") != "" {
		local, err := strconv.Atoi(f("localport"))
		if err != nil || local <= 0 {
			return domain.ErrInvalid
		}

		c.Resource.LocalPort = local
	}

	if rules := strings.TrimSpace(f("fallbacks")); rules != "" {
		return domain.DecodeMessage(strings.NewReader(rules), &c.Resource.Fallbacks)
	}

	return nil
}

func readClientTunnel(v *domain.ListenerConfig, f func(string) string) error {
	v.ClientMTU, v.ClientKeepalive, v.ClientKeepaliveMax = 0, 0, 0

	if raw := f("clientmtu"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return domain.ErrInvalid
		}

		v.ClientMTU = n
	}

	if raw := strings.TrimSpace(f("clientkeepalive")); raw != "" {
		lo, hi, ranged := strings.Cut(raw, "-")

		n, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			return domain.ErrInvalid
		}

		v.ClientKeepalive = int(n)

		if ranged {
			end, err := strconv.ParseUint(hi, 10, 16)
			if err != nil || n == 0 || end < n {
				return domain.ErrInvalid
			}

			v.ClientKeepaliveMax = int(end)
		}
	}

	return nil
}

func readClientOptions(v *domain.ListenerConfig, f func(string) string) error {
	if err := readClientTunnel(v, f); err != nil {
		return err
	}

	v.S1, v.S2, v.S3, v.S4 = f("s1"), f("s2"), f("s3"), f("s4")

	v.H1, v.H2, v.H3, v.H4 = f("h1"), f("h2"), f("h3"), f("h4")
	for key, dst := range map[string]*int{"jc": &v.Jc, "jmin": &v.Jmin, "jmax": &v.Jmax} {
		if raw := f(key); raw != "" {
			value, e := strconv.Atoi(raw)
			if e != nil {
				return e
			}

			*dst = value
		}
	}

	return nil
}
