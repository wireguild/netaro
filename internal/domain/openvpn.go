package domain

func (v LinkSpec) Transport(side string) string {
	suffix := ""
	if side == "client" && IsIPv6(v.Endpoint) || side == "server" && (IsIPv6(v.Listen) || v.Listen == "" && IsIPv6(v.Endpoint)) {
		suffix = "6"
	}

	if Protocols[v.Kind].transport == TransportTCP {
		return "tcp" + suffix + "-" + side
	}

	return TransportUDP + suffix
}
