package main

import (
	"errors"
	"fmt"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
)

const (
	pinDir  = "/sys/fs/bpf/snowfall"
	linkPin = pinDir + "/xdp_link"
)

func parseLPMKey(s string) (trie_ebpfIpv4LpmKey, error) {
	cidr := s
	if !strings.Contains(cidr, "/") {
		cidr += "/32" // just to be consisent
		// im assuming an IP with no mask is
		// an absolute matched-case
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return trie_ebpfIpv4LpmKey{}, fmt.Errorf("invalid address %q: %w", s, err)
	}
	if !p.Addr().Is4() {
		return trie_ebpfIpv4LpmKey{}, fmt.Errorf("invalid address %q: only IPv4 is supported", s)
	}
	p = p.Masked()
	return trie_ebpfIpv4LpmKey{
		Prefixlen: uint32(p.Bits()),
		Data:      p.Addr().As4(),
	}, nil
}

// down detaches the firewall and removes everything pinned by a previous run.
func down() {
	l, err := link.LoadPinnedLink(linkPin, nil)
	if err == nil {
		if err := l.Unpin(); err != nil {
			log.Fatalf("Unpinning link: %s", err)
		}
		l.Close() // last reference is gone, so XDP is detached
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("Loading pinned link: %s", err)
	}
	// a missing link means up failed halfway: still remove the leftover maps
	if err := os.RemoveAll(pinDir); err != nil {
		log.Fatalf("Removing pins: %s", err)
	}
	log.Println("Snowfall is down")
}

// verdictNames is indexed by enum verdict in trie_ebpf.c.
var verdictNames = []string{"passed", "dropped (blocklist)"}

// stats prints the packet counters of the running firewall.
func stats() {
	m, err := ebpf.LoadPinnedMap(pinDir+"/stats", nil)
	if err != nil {
		log.Fatalf("Opening stats (is Snowfall up?): %s", err)
	}
	defer m.Close()
	for i, name := range verdictNames {
		var perCPU []uint64
		if err := m.Lookup(uint32(i), &perCPU); err != nil {
			log.Fatalf("Reading stats: %s", err)
		}
		var total uint64
		for _, n := range perCPU {
			total += n
		}
		fmt.Printf("%-20s %d\n", name, total)
	}
}

// up loads the program, adds the rules, and attaches to the interface. The pins
// keep the firewall running after this process exits.
func up() error {
	ifname := "eth0"
	ipToBlock := "1.1.0.0/16"
	key, err := parseLPMKey(ipToBlock)
	if err != nil {
		return err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock: %w", err)
	}
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		return fmt.Errorf("creating %s (is bpffs mounted?): %w", pinDir, err)
	}
	var objs trie_ebpfObjects
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	if err := loadTrie_ebpfObjects(&objs, opts); err != nil {
		return fmt.Errorf("loading eBPF objects: %w", err)
	}
	defer objs.Close()
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return fmt.Errorf("getting interface %s: %w", ifname, err)
	}
	if err := objs.BlockedIps.Put(&key, uint32(1)); err != nil {
		return fmt.Errorf("blocking %s: %w", ipToBlock, err)
	}
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpProg,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		return fmt.Errorf("attaching XDP: %w", err)
	}
	defer l.Close() // the pin keeps the link alive after we exit
	if err := l.Pin(linkPin); err != nil {
		return fmt.Errorf("pinning link: %w", err)
	}
	log.Printf("Snowfall is up on %s", ifname)
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "down" {
		down()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "stats" {
		stats()
		return
	}
	if err := up(); err != nil {
		log.Fatalf("Starting Snowfall: %s", err)
	}
}
