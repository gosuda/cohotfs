package main

import (
	"os"

	"github.com/gosuda/cohotfs/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
