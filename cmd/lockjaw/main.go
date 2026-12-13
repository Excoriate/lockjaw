package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/Excoriate/lockjaw/internal/cli"
)

func main() {
	// A closed stdout is a delivery failure, including when a pipe closes early.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(cli.Main(os.Args[1:]))
}
