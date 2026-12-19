package cmd

import (
	"fmt"
	"os"

	"github.com/Egyan07/ViperFin/db"
)

// loadDB replaces the built-in signature database when a path is given.
func loadDB(path string) {
	if path == "" {
		return
	}
	if err := db.LoadFile(path); err != nil {
		fmt.Fprintf(os.Stderr, "Error loading signature database: %v\n", err)
		os.Exit(1)
	}
}
