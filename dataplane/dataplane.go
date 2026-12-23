package dataplane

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

// This is part of control plane, for now hopefully only)
// used for Up and down of the whole data plane
// State maintanence and other stuff to be managed by
// a bigger control plane (Snowctl)
const (
	pinDir  = "/sys/fs/bpf/snowfall"
	linkPin = pinDir + "/xdp_link"
)

func parseLPMKey(s string) (dataplaneIpv4LpmKey, error) {
	cidr := s
	if !strings.Contains(cidr, "/") {
		cidr += "/32" // just to be consisent
		// im assuming an IP with no mask is
		// an absolute matched-case
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return dataplaneIpv4LpmKey{}, fmt.Errorf("invalid address %q: %w", s, err)
	}
	if !p.Addr().Is4() {
		return dataplaneIpv4LpmKey{}, fmt.Errorf("invalid address %q: only IPv4 is supported", s)
	}
	p = p.Masked()
	return dataplaneIpv4LpmKey{
		Prefixlen: uint32(p.Bits()),
		Data:      p.Addr().As4(),
	}, nil
}

// removed last open refrence to the
// pinned bpf maps
func Down() {
	l, err := link.LoadPinnedLink(linkPin, nil)
	if err == nil {
		if err := l.Unpin(); err != nil {
			log.Fatalf("Unpinning link: %s", err)
		}
		l.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("Loading pinned link: %s", err)
	}
	if err := os.RemoveAll(pinDir); err != nil {
		log.Fatalf("Removing pins: %s", err)
	}
	log.Println("Snowfall is down")
}

// In same order as the bpf's file
var verdictNames = []string{"passed", "dropped (blocklist)", "allowlisted"}

func Stats() {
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

// Ups the dataplane
func Up() error {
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
	var objs dataplaneObjects
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	if err := loadDataplaneObjects(&objs, opts); err != nil {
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
