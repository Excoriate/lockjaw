package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/Excoriate/lockjaw/internal/cli"
)

func main() {
	// Let the CLI handle EPIPE as a delivery failure if a reader disconnects.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(cli.Main(os.Args[1:]))
}
