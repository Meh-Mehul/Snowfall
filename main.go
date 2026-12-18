package main

import (
	"encoding/binary"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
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

func main() {
	var ipToBlock = "57.131.143.82/32"
	key := convertStringToLPMKey(ipToBlock)
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Removing memlock:", err)
	}
	var objs trie_ebpfObjects
	if err := loadTrie_ebpfObjects(&objs, nil); err != nil {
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
	link, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpProg,
		Interface: iface.Index,
		Flags:     link.XDPGenericMode,
	})
	if err != nil {
		log.Fatalf("Attaching XDP:", err)
	}
	defer link.Close()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	log.Println("Detaching XDP program and exiting...")
}
