package agent

import (
	"github.com/wireguild/netaro/internal/domain"
)

func (n *Agent) localFamily(id string) (string, error) {
	kind, err := n.LocalKind(id)
	if err != nil {
		return "", err
	}

	return domain.Protocols[kind].Family, nil
}
