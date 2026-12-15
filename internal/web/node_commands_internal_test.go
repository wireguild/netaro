package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestQueuedCommandsCorrespondToWritablePanelRoutes(t *testing.T) {
	const id = "0vv1qbk7f87nrpq0v1a0"
	for kind, template := range nodeCommandRoutes {
		t.Run(kind, func(t *testing.T) {
			path := strings.Replace(template, "{id}", id, 1)
			command, ok := ResolveNodeCommand(path)
			if !ok || command.Kind != kind || command.PanelPath() != path {
				t.Fatalf("route %q resolves to %+v, %t", path, command, ok)
			}

			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				if route, ok := NodeResource(path, method); ok && route.Allows(method) && !route.Master {
					return
				}
			}

			t.Fatalf("route %q has no node mutation", path)
		})
	}
}

func TestQueuedCommandRejectsInvalidTargets(t *testing.T) {
	for _, command := range []NodeCommand{
		{Kind: "unknown"},
		{Kind: "client.configure"},
		{Kind: "client.configure", ID: "../configuration"},
		{Kind: CreateClientCommand, ID: "unexpected"},
	} {
		if got := command.PanelPath(); got != "" {
			t.Errorf("%+v has path %q", command, got)
		}
	}
}
