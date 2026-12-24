package agent

import (
	"github.com/wireguild/netaro/internal/domain"
)

func (w *hostRuntime) setLinkAddresses(v domain.LinkSpec, name string) error {
	if _, err := w.local("", "ip", "addr", "replace", v.Address, "dev", name); err != nil {
		return err
	}

	if v.Address6 != "" {
		_, err := w.local("", "ip", "-6", "addr", "replace", v.Address6, "dev", name, "nodad")
		return err
	}

	return nil
}
