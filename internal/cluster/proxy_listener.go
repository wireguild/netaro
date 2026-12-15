package cluster

import "github.com/wireguild/netaro/internal/cluster/proxyproto"

// SetTrustedProxies selects the TCP peers allowed to supply a PROXY v2 header.
func (m *Master) SetTrustedProxies(value string) error {
	prefixes, err := proxyproto.Parse(value)
	if err == nil {
		m.trustedProxies = prefixes
	}

	return err
}
