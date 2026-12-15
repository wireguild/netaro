package panel

import "github.com/wireguild/netaro/internal/panel/sysmetrics"

func (p *Panel) systemView() sysmetrics.Snapshot {
	if p.cfg.Discovery.Demo {
		return sysmetrics.Demo()
	}

	return p.metrics.Sample()
}
