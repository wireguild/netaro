package router

import (
	"context"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/router/sourcehealth"
)

// Health states for an outbound source address.
const (
	SourceChecking = sourcehealth.SourceChecking
	SourceBad      = sourcehealth.SourceBad
	SourceFailed   = sourcehealth.SourceFailed
	SourceOK       = sourcehealth.SourceOK
)

// RetrySourceChecks retries addresses after the server address configuration is saved.
func (e *Engine) RetrySourceChecks() {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.sourceTracker.Retry()
}

func (e *Engine) sourceStatus(ctx context.Context, route SourceRoute) SourceRoute {
	status := e.sourceTracker.Status(ctx, sourcehealth.Route{IP: route.IP, Path: route.healthPath(), Prepared: route.prepared})
	route.Up, route.State, route.Error = status.Up, status.State, status.Error

	route.Seen, route.Country = status.Seen, status.Country
	if status.FirstFailure {
		route.FirstFailure = true
	}

	return route
}

func (e *Engine) startSourceChecks(ctx context.Context, target *awg.Target, sources map[string]SourceRoute) {
	now := time.Now()

	remaining := e.sourceTracker.Remaining()
	for ip, route := range sources {
		if remaining <= 0 {
			break
		}

		if route.prepared && e.sourceTracker.Start(ctx, target.NetNS(), ip, route.Number, now) {
			remaining--
		}
	}
}

func (route SourceRoute) healthPath() sourcehealth.Path {
	return sourcehealth.Path{Scope: route.scope, Interface: route.Interface, LocalIP: route.LocalIP, Gateway: route.gateway, Number: route.Number, Index: route.ifIndex}
}
