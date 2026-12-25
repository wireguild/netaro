package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/wireguild/netaro/internal/app"
	"github.com/wireguild/netaro/internal/membudget"
)

func main() {
	log.SetFlags(log.Flags() | log.LUTC)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	membudget.Start(ctx)
	err := app.Run(ctx, os.Args[1:])

	cancel()

	if err != nil {
		log.Fatal(err)
	}
}
