// Snowfall's dataplane entry point: it starts, stops and inspects the data plane.
package main

import (
	dp "github.com/Meh-Mehul/Snowfall/dataplane"
	"log"
	"os"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "down" {
		dp.Down()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "stats" {
		dp.Stats()
		return
	}
	if err := dp.Up(); err != nil {
		log.Fatalf("Starting Snowfall: %s", err)
	}
}
