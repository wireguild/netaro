package agent

import (
	"encoding/json"

	"github.com/wireguild/netaro/internal/domain"
)

func (w *hostRuntime) checkListen(addr string) error {
	raw, err := w.local("", "ip", "-j", domain.IPFlag(addr), "addr", "show", "to", domain.HostPrefix(addr))
	if err != nil {
		return err
	}

	var links []struct {
		Addresses []struct{ Local string } `json:"addr_info"`
	}
	if json.Unmarshal([]byte(raw), &links) != nil {
		return domain.ErrInvalid
	}

	for _, l := range links {
		for _, ip := range l.Addresses {
			if ip.Local == addr {
				return nil
			}
		}
	}

	return domain.ErrInvalid
}
