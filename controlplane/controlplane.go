// snowctl, Snowfall's control plane. It only talks to the data plane through
// the exported functions of the dataplane package.
//
// Build it from the project's root: go build -o snowctl ./controlplane
package main

import (
	"fmt"
	dp "github.com/Meh-Mehul/Snowfall/dataplane"
	"log"
	"os"
)

const usage = `Usage: snowctl <command>

  apply -f <file>  check a YAML file and store it as the state
  state            print the stored state
  up               start the firewall with the stored state
  down             stop the firewall, the state is kept
  stats            print the packet counters
`

func main() {
	log.SetFlags(0)
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 3 && args[0] == "apply" && args[1] == "-f":
		err = apply(args[2])
	case len(args) == 1 && args[0] == "state":
		err = printState()
	case len(args) == 1 && args[0] == "up":
		err = up()
	case len(args) == 1 && args[0] == "down":
		dp.Down()
	case len(args) == 1 && args[0] == "stats":
		dp.Stats()
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatalf("snowctl: %s", err)
	}
}

// apply only stores the state for now, a running firewall doesn't change
func apply(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := parseState(data); err != nil {
		return fmt.Errorf("%s was not applied:\n%w", path, err)
	}
	if err := saveState(data); err != nil {
		return fmt.Errorf("storing state: %w", err)
	}
	fmt.Printf("State stored in %s, it is used at the next snowctl up\n", statePath)
	return nil
}

func printState() error {
	data, err := readStateFile()
	if err != nil {
		return err
	}
	if len(data) == 0 {
		fmt.Println("# the state is empty: no rules")
		return nil
	}
	_, err = os.Stdout.Write(data)
	return err
}

func up() error {
	state, err := loadState()
	if err != nil {
		return err
	}
	if err := dp.Up(state.Spec.Interface); err != nil {
		return err
	}
	if err := state.writeRules(); err != nil {
		dp.Down()
		return fmt.Errorf("writing rules: %w", err)
	}
	return nil
}
