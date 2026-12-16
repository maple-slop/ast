package main

import (
	"os"

	"github.com/maple-slop/assets/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
