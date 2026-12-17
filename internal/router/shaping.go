package router

import (
	"context"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/awg/config"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/shaping"
)

type speeds struct{ down, up float64 }

func shapingTarget(t *awg.Target) shaping.Target {
	return shaping.Target{Namespace: t.NetNS(), Interface: t.Interface, Demo: t.Kind == awg.TargetDemo}
}

func shapingExitLayout() shaping.ExitLayout {
	return shaping.ExitLayout{Prefix: exitLinkPrefix, Slots: maxExitSlots}
}

func (e *Engine) configureShaping(ctx context.Context, target *awg.Target, cfg *config.Config, settings Settings, exits map[string]Exit) data.Object {
	var limits []shaping.ExitLimit

	for _, upstream := range data.Rows(settings.Upstreams) {
		exit := exits[data.String(upstream["id"])]
		if exit.Interface == "" || exit.State == ExitDisabled || !config.ValidInterface(exit.Interface) {
			continue
		}

		limits = append(limits, shaping.ExitLimit{
			Interface: exit.Interface, Slot: exit.Number,
			Upload: data.Number(upstream["rate_up"]), Download: data.Number(upstream["rate_down"]),
		})
	}

	plan := shaping.Build(target.Interface, cfg.Peers, settings.Limits, settings.Network.DownloadLimit, settings.Network.UploadLimit, limits)

	return e.shaping.Apply(ctx, shapingTarget(target), plan, shapingExitLayout())
}
