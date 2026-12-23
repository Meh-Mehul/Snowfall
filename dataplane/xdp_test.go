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

func addRule(t *testing.T, m *ebpf.Map, cidr string) {
	t.Helper()
	key, err := parseLPMKey(cidr)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Put(&key, uint32(1)); err != nil {
		t.Fatal(err)
	}
}

func TestAllowlistBeatsBlocklist(t *testing.T) {
	objs := loadForTest(t)
	addRule(t, objs.BlockedIps, "1.1.0.0/16")
	addRule(t, objs.AllowlistIps, "1.1.1.1")

	tests := []struct {
		src  string
		want uint32
		why  string
	}{
		{"1.1.1.1", xdpPass, "allowed, although its /16 is blocked"},
		{"1.1.1.2", xdpDrop, "blocked by the /16 and not allowed"},
		{"8.8.8.8", xdpPass, "matches no rule"},
	}
	for _, tt := range tests {
		got, err := objs.XdpProg.Run(&ebpf.RunOptions{Data: packet(tt.src)})
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("%s: got %d, want %d (%s)", tt.src, got, tt.want, tt.why)
		}
	}

	// exactly one packet (1.1.1.1) should be counted as allowlisted
	var perCPU []uint64
	if err := objs.Stats.Lookup(uint32(2), &perCPU); err != nil { // V_ALLOWLIST
		t.Fatal(err)
	}
	var total uint64
	for _, n := range perCPU {
		total += n
	}
	if total != 1 {
		t.Errorf("allowlist counter: got %d, want 1", total)
	}
}
