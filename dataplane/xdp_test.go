package dataplane

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// XDP return codes, from linux/bpf.h.
const (
	xdpDrop = 1
	xdpPass = 2
)

// loadForTest loads the XDP program with unpinned maps, so the test never
// touches a running Snowfall. It skips the test when not run as root.
func loadForTest(t *testing.T) *dataplaneObjects {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("needs root (build with go test -c, then run with sudo): %s", err)
	}
	spec, err := loadDataplane()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	var objs dataplaneObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("needs root: %s", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { objs.Close() })
	return &objs
}

// packet builds an Ethernet + IPv4 header from src. The program reads only
// the EtherType and the source address, so the rest can stay zero.
func packet(src string) []byte {
	pkt := make([]byte, 14+20)
	pkt[12], pkt[13] = 0x08, 0x00 // EtherType: IPv4
	pkt[14] = 0x45                // IPv4, 20-byte header
	a := netip.MustParseAddr(src).As4()
	copy(pkt[14+12:], a[:]) // source address
	return pkt
}

func mustAddRule(t *testing.T, m *ebpf.Map, cidr string) {
	t.Helper()
	if err := addRule(m, cidr); err != nil {
		t.Fatal(err)
	}
}

// expect sends one packet through the program and checks the XDP action.
func expect(t *testing.T, objs *dataplaneObjects, pkt []byte, want uint32, why string) {
	t.Helper()
	got, err := objs.XdpProg.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("got action %d, want %d (%s)", got, want, why)
	}
}

// expectStats checks every counter; verdicts missing from want must be 0.
func expectStats(t *testing.T, objs *dataplaneObjects, want map[string]uint64) {
	t.Helper()
	counters, err := readStats(objs.Stats)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range counters {
		if c.Packets != want[c.Name] {
			t.Errorf("counter %q: got %d, want %d", c.Name, c.Packets, want[c.Name])
		}
	}
}

// Needs no root: catches an enum verdict change that Go doesn't know about.
func TestVerdictNamesMatchC(t *testing.T) {
	spec, err := loadDataplane()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(verdictNames), int(spec.Maps["stats"].MaxEntries); got != want {
		t.Errorf("verdictNames has %d entries, enum verdict has %d", got, want)
	}
}

func TestAllowlistBeatsBlocklist(t *testing.T) {
	objs := loadForTest(t)
	mustAddRule(t, objs.BlockedIps, "1.1.0.0/16")
	mustAddRule(t, objs.AllowlistIps, "1.1.1.1")

	expect(t, objs, packet("1.1.1.1"), xdpPass, "allowed, although its /16 is blocked")
	expect(t, objs, packet("1.1.1.2"), xdpDrop, "blocked by the /16 and not allowed")
	expect(t, objs, packet("8.8.8.8"), xdpPass, "matches no rule")

	expectStats(t, objs, map[string]uint64{
		"passed":              1,
		"passed (allowlist)":  1,
		"dropped (blocklist)": 1,
	})
}

func TestDefaultDrop(t *testing.T) {
	objs := loadForTest(t)
	mustAddRule(t, objs.AllowlistIps, "1.1.1.1")
	want := Config{DefaultDrop: true, EventSample: 1, RateLimitPPS: 2, RateLimitBurst: 3}
	if err := writeConfig(objs.Config, want); err != nil {
		t.Fatal(err)
	}
	if got, err := readConfig(objs.Config); err != nil || got != want {
		t.Fatalf("config: got %+v, %v; want %+v", got, err, want)
	}
	arp := packet("8.8.8.8")
	arp[12], arp[13] = 0x08, 0x06 // EtherType: ARP

	expect(t, objs, packet("1.1.1.1"), xdpPass, "allowlisted")
	expect(t, objs, packet("8.8.8.8"), xdpDrop, "matches no rule")
	expect(t, objs, arp, xdpPass, "default drop must not break ARP")

	expectStats(t, objs, map[string]uint64{
		"passed (allowlist)": 1,
		"dropped (default)":  1,
		"passed (not ipv4)":  1,
	})
}

func TestRuleHitsAndDelete(t *testing.T) {
	objs := loadForTest(t)
	mustAddRule(t, objs.BlockedIps, "10.1.2.3/8")
	expect(t, objs, packet("10.9.9.9"), xdpDrop, "blocked by the /8")
	expect(t, objs, packet("10.0.0.1"), xdpDrop, "blocked by the /8")

	rules, err := readRules(objs.BlockedIps)
	if err != nil {
		t.Fatal(err)
	}
	want := Rule{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Hits: 2}
	if len(rules) != 1 || rules[0] != want {
		t.Errorf("rules: got %v, want [%v]", rules, want)
	}

	if err := deleteRule(objs.BlockedIps, "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	expect(t, objs, packet("10.9.9.9"), xdpPass, "rule was deleted")
	if err := deleteRule(objs.BlockedIps, "10.0.0.0/8"); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("deleting a missing rule: got %v, want ErrKeyNotExist", err)
	}
}
