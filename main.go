package main

import (
	"encoding/binary"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"log"
	"net"
	"os"
)

const (
	pinDir  = "/sys/fs/bpf/snowfall"
	linkPin = pinDir + "/xdp_link"
)

func convertStringToLPMKey(ip string) trie_ebpfIpv4LpmKey {
	ip_rep, ipNet, _ := net.ParseCIDR(ip)
	ip4 := ip_rep.To4()
	maskLen, _ := ipNet.Mask.Size()
	return trie_ebpfIpv4LpmKey{
		Prefixlen: uint32(maskLen),
		Data:      binary.BigEndian.Uint32(ip4),
	}
}

// down detaches the firewall and removes everything pinned by a previous run.
func down() {
	l, err := link.LoadPinnedLink(linkPin, nil)
	if err != nil {
		log.Fatalf("Loading pinned link: %s", err)
	}
	if err := l.Unpin(); err != nil {
		log.Fatalf("Unpinning link: %s", err)
	}
	l.Close() // last reference is gone, so XDP is detached
	if err := os.RemoveAll(pinDir); err != nil {
		log.Fatalf("Removing pins: %s", err)
	}
	log.Println("Snowfall is down")
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "down" {
		down()
		return
	}
	var ipToBlock = "57.131.143.82/32"
	key := convertStringToLPMKey(ipToBlock)
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Removing memlock: %s", err)
	}
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		log.Fatalf("Creating %s (is bpffs mounted?): %s", pinDir, err)
	}
	var objs trie_ebpfObjects
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	if err := loadTrie_ebpfObjects(&objs, opts); err != nil {
		log.Fatal("Loading eBPF objects:", err)
	}
	defer objs.Close()
	ifname := "eth0"
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", ifname, err)
	}

	if err := objs.trie_ebpfMaps.BlockedIps.Put(&key, uint32(1)); err != nil {
		log.Fatalf("Error adding to Map: %s", err)
	}
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpProg,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("Attaching XDP: %s", err)
	}
	defer l.Close() // the pin keeps the link alive after we exit
	if err := l.Pin(linkPin); err != nil {
		log.Fatalf("Pinning link: %s", err)
	}
	log.Printf("Snowfall is up on %s", ifname)
}
