package app

import (
	"context"
	"errors"
	"os"

	"github.com/wireguild/netaro/internal/agent"
)

func cleanupAgent(ctx context.Context, args []string) error {
	if len(args) != 2 || os.Geteuid() != 0 || (args[1] != "/opt/netaro/gateway/agent" && args[1] != "/opt/netaro/agent") {
		return errors.New(cliUsage)
	}

	return agent.Uninstall(ctx, args[1])
}
