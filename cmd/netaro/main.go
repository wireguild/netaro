package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/wireguild/netaro/internal/app"
)

func main() {
	log.SetFlags(log.Flags() | log.LUTC)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := app.Run(ctx, os.Args[1:])

	cancel()

	if err != nil {
		log.Fatal(err)
	}
}
