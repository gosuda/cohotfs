package main

import (
	"context"
	"fmt"
	"os"

	"github.com/gosuda/cohotfs/internal/shim"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "cohotfs-shim: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: cohotfs-shim <init | credential-helper <op> | -Y <action> ...>")
	}

	ctx := context.Background()
	switch args[0] {
	case "init":
		if len(args) > 1 {
			return fmt.Errorf("init takes no additional arguments")
		}
		return shim.RunInit(ctx, shim.DefaultInitOptions())

	case "credential-helper":
		if len(args) != 2 {
			return fmt.Errorf("usage: cohotfs-shim credential-helper <get|store|erase>")
		}
		return shim.RunCredentialHelper(shim.DefaultBootJSONPath, args[1], os.Stdin, os.Stdout)

	default:
		if shim.HasSSHSignFlag(args) {
			return shim.RunSSHSignProgram(
				ctx,
				args,
				shim.DefaultSignRPCAddr,
				shim.DefaultSSHKeygenPath,
				os.Stdin,
				os.Stdout,
				os.Stderr,
			)
		}
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}
