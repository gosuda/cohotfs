//go:build !unix

package shim

import (
	"context"
	"os"
)

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func startReaper(_ context.Context) func() {
	return func() {}
}

func forwardShutdownAndReap() {}
