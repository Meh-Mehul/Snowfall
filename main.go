package main

import (
	"github.com/Meh-Mehul/Snowfall/snowctl/controlplane"
	"os"
)

func main() {
	controlplane.Run(os.Args[1:])
}
