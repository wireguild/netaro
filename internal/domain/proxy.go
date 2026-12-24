package domain

import (
	"encoding/binary"
	"fmt"
)

const (
	AddressField  = "address"
	PortField     = "port"
	UserField     = "user"
	TagField      = "tag"
	InboundsField = "inbounds"
	SecurityField = "security"
	ProtocolField = "protocol"
)

func (p PeerSpec) Email() string { return fmt.Sprintf("%s.g%d", p.ID, p.KeyGeneration) }

func (p PeerSpec) Mark() uint32 {
	return 0x40000000 | binary.BigEndian.Uint32(Digest([]byte(p.Email()))[:4])&0xfffffff
}

func (v ProxySpec) API() string {
	return fmt.Sprintf("127.0.0.1:%d", v.APIPort())
}
