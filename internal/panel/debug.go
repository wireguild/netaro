package panel

import (
	"context"
	"fmt"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router"
)

func (p *Panel) debug(ctx context.Context) data.Object {
	n := p.current()

	out := data.Object{"ruleset": router.Render(n.plan), "ip_rules": "", "routes": "", "commands": []string{}}
	if n.target == nil || n.target.Kind == awg.TargetDemo {
		return out
	}

	ctx, stop := context.WithTimeout(ctx, 4*time.Second)
	rules, _ := n.target.Net(ctx, "", "ip", "-4", "rule", "show")
	routes, _ := n.target.Net(ctx, "", "ip", "-4", keyRoute, "show", "table", "all")

	stop()

	out["ip_rules"], out["routes"] = rules, routes
	if err := n.issue; err != nil {
		out[keyError] = fmt.Sprint(err)
	}

	return out
}
