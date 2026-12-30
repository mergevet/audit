package main

import (
	"fmt"
	"os"

	"github.com/mergevet/audit/engine/internal/engine"
)

func main() {
	if err := engine.RunCLI(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "audit-engine:", err)
		os.Exit(1)
	}
}
