package main

import (
	"context"
	"errors"
	"flag"
	"math"
	"os"

	"github.com/wireguild/netaro/internal/panel"
)

func runDemo(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet(cmdDemo, flag.ContinueOnError)
	port := flags.Int("port", 8080, "HTTP port on 127.0.0.1")
	traffic := flags.Bool("traffic", false, "show simulated traffic and traffic history")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if flags.NArg() != 0 || *port < 1 || *port > math.MaxUint16 {
		return errors.New("usage: netaro demo [--port 1-65535] [--traffic]")
	}

	dir, err := os.MkdirTemp("", "netaro-demo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	cfg, err := panel.DemoConfig(dir, *port, *traffic)
	if err != nil {
		return err
	}

	return serveDemoPanel(ctx, cfg, systemFlags{})
}
