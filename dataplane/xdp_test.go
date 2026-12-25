package dataplane

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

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

// l4Packet is packet plus a protocol and the first 4 bytes of a TCP/UDP header
// (the ports). options adds that many bytes of IPv4 options in between.
func l4Packet(src string, proto uint8, dport uint16, options int) []byte {
	pkt := packet(src)
	pkt[14] = 0x40 | byte((20+options)/4) // header length, in 4-byte words
	pkt[14+9] = proto
	pkt = append(pkt, make([]byte, options)...)
	return append(pkt, 0x30, 0x39, byte(dport>>8), byte(dport)) // source port 12345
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
	want := Config{DefaultDrop: true}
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

func TestPortRules(t *testing.T) {
	objs := loadForTest(t)
	mustAddRule(t, objs.AllowlistIps, "1.1.1.1")
	const icmp = 1
	for _, r := range []PortRule{{Proto: protoTCP, Port: 23}, {Proto: icmp}} {
		if err := addPortRule(objs.BlockedPortsProtocol, r.Proto, r.Port); err != nil {
			t.Fatal(err)
		}
	}

	src := "8.8.8.8"
	expect(t, objs, l4Packet(src, protoTCP, 23, 0), xdpDrop, "tcp/23 is blocked")
	expect(t, objs, l4Packet(src, protoTCP, 23, 8), xdpDrop, "tcp/23 behind IPv4 options")
	expect(t, objs, l4Packet(src, protoTCP, 80, 0), xdpPass, "tcp/80 is not blocked")
	expect(t, objs, l4Packet(src, protoUDP, 23, 0), xdpPass, "udp/23 is not blocked")
	expect(t, objs, l4Packet(src, icmp, 0, 0), xdpDrop, "all ICMP is blocked")
	expect(t, objs, l4Packet("1.1.1.1", protoTCP, 23, 0), xdpPass, "the allowlist wins")

	fragment := l4Packet(src, protoTCP, 23, 0)
	fragment[14+7] = 1 // fragment offset: not the first one, so not a TCP header
	expect(t, objs, fragment, xdpPass, "a later fragment has no port")

	expectStats(t, objs, map[string]uint64{
		"passed":             3,
		"passed (allowlist)": 1,
		"dropped (port)":     3,
	})

	rules, err := readPortRules(objs.BlockedPortsProtocol)
	if err != nil {
		t.Fatal(err)
	}
	hits := map[PortRule]bool{}
	for _, r := range rules {
		hits[r] = true
	}
	if len(rules) != 2 || !hits[PortRule{protoTCP, 23, 2}] || !hits[PortRule{icmp, 0, 1}] {
		t.Errorf("rules: got %v, want tcp/23 with 2 hits and icmp with 1", rules)
	}

	if err := deletePortRule(objs.BlockedPortsProtocol, protoTCP, 23); err != nil {
		t.Fatal(err)
	}
	expect(t, objs, l4Packet(src, protoTCP, 23, 0), xdpPass, "rule was deleted")
}

// Needs no root: the rule is rejected before the map is used.
func TestPortRuleNeedsTCPOrUDP(t *testing.T) {
	if err := addPortRule(nil, 1, 8); err == nil {
		t.Error("icmp with a port: expected an error")
	}
}

func TestRateLimit(t *testing.T) {
	objs := loadForTest(t)
	// 1 per second: the test's packets arrive well within the gap
	if err := addRateLimit(objs.RateLimitedIps, "1.1.0.0/16", 1, 1); err != nil {
		t.Fatal(err)
	}
	expect(t, objs, packet("1.1.1.1"), xdpPass, "first packet")
	expect(t, objs, packet("1.1.1.1"), xdpDrop, "second packet is too early")
	expect(t, objs, packet("1.1.1.2"), xdpPass, "each IP has its own limit")
	expect(t, objs, packet("8.8.8.8"), xdpPass, "outside the prefix")
	expect(t, objs, packet("8.8.8.8"), xdpPass, "outside the prefix")

	expectStats(t, objs, map[string]uint64{
		"passed":               4,
		"dropped (rate limit)": 1,
	})

	limits, err := readRateLimits(objs.RateLimitedIps)
	if err != nil {
		t.Fatal(err)
	}
	want := RateLimit{Prefix: netip.MustParsePrefix("1.1.0.0/16"), PPS: 1, Burst: 1}
	if len(limits) != 1 || limits[0] != want {
		t.Errorf("limits: got %v, want [%v]", limits, want)
	}

	if err := deleteRule(objs.RateLimitedIps, "1.1.0.0/16"); err != nil {
		t.Fatal(err)
	}
	expect(t, objs, packet("1.1.1.1"), xdpPass, "limit was deleted")
}

// Needs no root: the limit is rejected before the map is used.
func TestRateLimitNeedsValidNumbers(t *testing.T) {
	for _, l := range []RateLimit{{PPS: 0, Burst: 1}, {PPS: nsPerSecond + 1, Burst: 1}, {PPS: 1, Burst: 0}} {
		if err := addRateLimit(nil, "1.1.1.1", l.PPS, l.Burst); err == nil {
			t.Errorf("pps %d, burst %d: expected an error", l.PPS, l.Burst)
		}
	}
}

func TestRateLimitBurst(t *testing.T) {
	objs := loadForTest(t)
	// the /0 is the default, the /32 overrides it
	if err := addRateLimit(objs.RateLimitedIps, "0.0.0.0/0", 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := addRateLimit(objs.RateLimitedIps, "1.1.1.1", 5, 3); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		expect(t, objs, packet("1.1.1.1"), xdpPass, "within the burst")
	}
	expect(t, objs, packet("1.1.1.1"), xdpDrop, "burst used up")
	expect(t, objs, packet("8.8.8.8"), xdpPass, "first packet under the default")
	expect(t, objs, packet("8.8.8.8"), xdpDrop, "the default has no burst")

	time.Sleep(250 * time.Millisecond) // one 200 ms gap
	expect(t, objs, packet("1.1.1.1"), xdpPass, "one packet earned back")
	expect(t, objs, packet("1.1.1.1"), xdpDrop, "but only one")
}

// dnsReply builds a DNS reply from src with one question and one fake answer.
func dnsReply(src, domain string) []byte {
	pkt := packet(src)
	pkt[14+9] = protoUDP
	pkt = append(pkt, 0, 53, 0x30, 0x39, 0, 0, 0xAB, 0xCD) // UDP: port 53 to 12345, checksum
	pkt = append(pkt, 0x12, 0x34, 0x83, 0x80)              // DNS: id, flags (reply, truncated)
	pkt = append(pkt, 0, 1, 0, 1, 0, 0, 0, 0)              // 1 question, 1 answer
	for _, label := range strings.Split(domain, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0, 0, 1, 0, 1)        // end of name, type A, class IN
	return append(pkt, make([]byte, 16)...) // the answer
}

func TestBlockDomain(t *testing.T) {
	objs := loadForTest(t)
	if err := addDomain(objs.BlockedDomains, "example.com"); err != nil {
		t.Fatal(err)
	}
	mustAddRule(t, objs.AllowlistIps, "1.1.1.1")

	const udp, dns = 14 + 20, 14 + 20 + 8
	check := func(pkt []byte, blocked bool, why string) {
		t.Helper()
		want := bytes.Clone(pkt)
		if blocked {
			copy(want[udp+6:], []byte{0, 0})                               // no checksum
			copy(want[dns+2:], []byte{0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0}) // not truncated, NXDOMAIN, no answers
		}
		opts := &ebpf.RunOptions{Data: pkt, DataOut: make([]byte, len(pkt)+256)}
		action, err := objs.XdpProg.Run(opts)
		if err != nil {
			t.Fatal(err)
		}
		if action != xdpPass {
			t.Errorf("%s: got action %d, want pass", why, action)
		}
		if !bytes.Equal(opts.DataOut, want) {
			t.Errorf("%s: packet is\n% x, want\n% x", why, opts.DataOut, want)
		}
	}
	check(dnsReply("8.8.8.8", "example.com"), true, "the domain itself")
	check(dnsReply("8.8.8.8", "www.EXAMPLE.com"), true, "a subdomain, in mixed case")
	check(dnsReply("1.1.1.1", "example.com"), true, "from an allowlisted server")
	check(dnsReply("8.8.8.8", "notexample.com"), false, "another domain with the same ending")
	check(dnsReply("8.8.8.8", "example.org"), false, "another domain")
	check(dnsReply("8.8.8.8", "example.com")[:dns+12+5], false, "cut off inside the name")

	expectStats(t, objs, map[string]uint64{"dns blocked": 3, "passed": 3})

	rules, err := readDomains(objs.BlockedDomains)
	if err != nil {
		t.Fatal(err)
	}
	want := DomainRule{Domain: "example.com", Hits: 3}
	if len(rules) != 1 || rules[0] != want {
		t.Errorf("domains: got %v, want [%v]", rules, want)
	}

	if err := deleteDomain(objs.BlockedDomains, "example.com"); err != nil {
		t.Fatal(err)
	}
	check(dnsReply("8.8.8.8", "example.com"), false, "rule was deleted")
}
