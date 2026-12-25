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
	if err := dp.Up("lo"); err != nil {
		log.Fatalf("Starting Snowfall: %s", err)
	}
	if err := dp.AddRule(dp.Blocklist, "1.1.0.0/16"); err != nil {
		log.Fatalf("Adding test rule: %s", err)
	}

	// if err := dp.AddPortRule(1, 0); err != nil { // block all ICMP
	// 	log.Fatalf("Adding port rule: %s", err)
	// }

	if err := dp.AddDomain("example.com"); err != nil { // and its subdomains
		log.Fatalf("Adding test domain: %s", err)
	}
}
