package syncwire

import "crypto/tls"

// AgentGroups restricts node synchronization to hybrid key exchange.
func AgentGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
}

// HTTPSConfig also allows classical groups for browsers and external HTTPS services.
func HTTPSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: append(AgentGroups(), tls.X25519, tls.CurveP384),
	}
}
