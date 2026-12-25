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
	pinDir       = "/sys/fs/bpf/snowfall"
	linkPin      = pinDir + "/xdp_link"
	rateLimitMap = "rate_limited_ips"
	domainMap    = "blocked_domains"
)

// IP protocol numbers that have ports
const (
	protoTCP = 6
	protoUDP = 17
)

func ParseLPMKey(s string) (dataplaneIpv4LpmKey, error) {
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

type List string

const (
	Blocklist List = "blocked_ips"
	Allowlist List = "allowlist_ips"
)

type Rule struct {
	Prefix netip.Prefix
	Hits   uint64
}

// PortRule blocks one destination port, or a whole protocol if Port is 0
type PortRule struct {
	Proto uint8 // IP protocol number: 1 ICMP, 6 TCP, 17 UDP
	Port  uint16
	Hits  uint64
}

// RateLimit caps every source IP inside Prefix at PPS packets per second on
// average, of which Burst may arrive back to back
type RateLimit struct {
	Prefix netip.Prefix
	PPS    uint32
	Burst  uint32
}

// DomainRule blocks a domain and all its subdomains
type DomainRule struct {
	Domain string
	Hits   uint64
}

type Config struct {
	DefaultDrop bool
}

type Counter struct {
	Name    string
	Packets uint64
}

// In same order as the bpf's file
var verdictNames = []string{
	"passed",
	"passed (not ipv4)",
	"passed (allowlist)",
	"dropped (blocklist)",
	"dropped (default)",
	"dropped (port)",
	"dropped (rate limit)",
	"dns blocked",
}

// withMap runs fn on a pinned map of the running dataplane.
func withMap(name string, fn func(*ebpf.Map) error) error {
	m, err := ebpf.LoadPinnedMap(pinDir+"/"+name, nil)
	if err != nil {
		return fmt.Errorf("opening %s (is Snowfall up?): %w", name, err)
	}
	defer m.Close()
	return fn(m)
}

// AddRule adds an address or CIDR to a list.
// Already existing rule resets the hist counter
func AddRule(l List, cidr string) error {
	return withMap(string(l), func(m *ebpf.Map) error { return addRule(m, cidr) })
}

func DeleteRule(l List, cidr string) error {
	return withMap(string(l), func(m *ebpf.Map) error { return deleteRule(m, cidr) })
}

func Rules(l List) ([]Rule, error) {
	var rules []Rule
	err := withMap(string(l), func(m *ebpf.Map) (err error) {
		rules, err = readRules(m)
		return err
	})
	return rules, err
}

const portMap = "blocked_ports_protocol"

// AddPortRule blocks a destination port, or the whole protocol if port is 0.
// Like AddRule, it resets the hit counter of an existing rule
func AddPortRule(proto uint8, port uint16) error {
	return withMap(portMap, func(m *ebpf.Map) error { return addPortRule(m, proto, port) })
}

func DeletePortRule(proto uint8, port uint16) error {
	return withMap(portMap, func(m *ebpf.Map) error { return deletePortRule(m, proto, port) })
}

func PortRules() ([]PortRule, error) {
	var rules []PortRule
	err := withMap(portMap, func(m *ebpf.Map) (err error) {
		rules, err = readPortRules(m)
		return err
	})
	return rules, err
}

// AddRateLimit limits each source IP in cidr to pps packets per second, with
// up to burst packets back to back (1 = evenly spaced packets only).
// "0.0.0.0/0" sets a default for sources without a more specific limit.
// Adding an existing cidr again changes its limit
func AddRateLimit(cidr string, pps, burst uint32) error {
	return withMap(rateLimitMap, func(m *ebpf.Map) error { return addRateLimit(m, cidr, pps, burst) })
}

func DeleteRateLimit(cidr string) error {
	return withMap(rateLimitMap, func(m *ebpf.Map) error { return deleteRule(m, cidr) })
}

func RateLimits() ([]RateLimit, error) {
	var limits []RateLimit
	err := withMap(rateLimitMap, func(m *ebpf.Map) (err error) {
		limits, err = readRateLimits(m)
		return err
	})
	return limits, err
}

// AddDomain blocks a domain and all its subdomains, by turning DNS replies
// for them into "no such domain".
// Like AddRule, it resets the hit counter of an existing rule
func AddDomain(domain string) error {
	return withMap(domainMap, func(m *ebpf.Map) error { return addDomain(m, domain) })
}

func DeleteDomain(domain string) error {
	return withMap(domainMap, func(m *ebpf.Map) error { return deleteDomain(m, domain) })
}

func Domains() ([]DomainRule, error) {
	var rules []DomainRule
	err := withMap(domainMap, func(m *ebpf.Map) (err error) {
		rules, err = readDomains(m)
		return err
	})
	return rules, err
}

func SetConfig(c Config) error {
	return withMap("config", func(m *ebpf.Map) error { return writeConfig(m, c) })
}

// GetConfig returns the current runtime defaults.
func GetConfig() (Config, error) {
	var c Config
	err := withMap("config", func(m *ebpf.Map) (err error) {
		c, err = readConfig(m)
		return err
	})
	return c, err
}

// ReadStats returns one counter per verdict.
func ReadStats() ([]Counter, error) {
	var counters []Counter
	err := withMap("stats", func(m *ebpf.Map) (err error) {
		counters, err = readStats(m)
		return err
	})
	return counters, err
}

func Stats() {
	counters, err := ReadStats()
	if err != nil {
		log.Fatalf("Reading stats: %s", err)
	}
	for _, c := range counters {
		fmt.Printf("%-22s %d\n", c.Name, c.Packets)
	}
}

func addRule(m *ebpf.Map, cidr string) error {
	key, err := ParseLPMKey(cidr)
	if err != nil {
		return err
	}
	if err := m.Put(&key, &dataplaneRule{}); err != nil {
		return fmt.Errorf("adding %s: %w", cidr, err)
	}
	return nil
}

func CheckPortRule(proto uint8, port uint16) error {
	// only TCP and UDP ports are read, so any other port rule never matches
	if port != 0 && proto != protoTCP && proto != protoUDP {
		return fmt.Errorf("protocol %d has no ports, use port 0 to block all of it", proto)
	}
	return nil
}

func addPortRule(m *ebpf.Map, proto uint8, port uint16) error {
	if err := CheckPortRule(proto, port); err != nil {
		return err
	}
	if err := m.Put(&dataplaneProtoPort{Proto: proto, Port: port}, &dataplaneRule{}); err != nil {
		return fmt.Errorf("adding protocol %d port %d: %w", proto, port, err)
	}
	return nil
}

func deletePortRule(m *ebpf.Map, proto uint8, port uint16) error {
	if err := m.Delete(&dataplaneProtoPort{Proto: proto, Port: port}); err != nil {
		return fmt.Errorf("deleting protocol %d port %d: %w", proto, port, err)
	}
	return nil
}

func readPortRules(m *ebpf.Map) ([]PortRule, error) {
	var (
		rules []PortRule
		key   dataplaneProtoPort
		val   dataplaneRule
	)
	it := m.Iterate()
	for it.Next(&key, &val) {
		rules = append(rules, PortRule{Proto: key.Proto, Port: key.Port, Hits: val.Hits})
	}
	return rules, it.Err()
}

func deleteRule(m *ebpf.Map, cidr string) error {
	key, err := ParseLPMKey(cidr)
	if err != nil {
		return err
	}
	if err := m.Delete(&key); err != nil {
		return fmt.Errorf("deleting %s: %w", cidr, err)
	}
	return nil
}

func readRules(m *ebpf.Map) ([]Rule, error) {
	var (
		rules []Rule
		key   dataplaneIpv4LpmKey
		val   dataplaneRule
	)
	it := m.Iterate()
	for it.Next(&key, &val) {
		rules = append(rules, Rule{
			Prefix: netip.PrefixFrom(netip.AddrFrom4(key.Data), int(key.Prefixlen)),
			Hits:   val.Hits,
		})
	}
	return rules, it.Err()
}

const nsPerSecond = 1_000_000_000

func CheckRateLimit(cidr string, pps, burst uint32) error {
	if _, err := ParseLPMKey(cidr); err != nil {
		return err
	}
	// above nsPerSecond the gap would round down to 0, which is no limit
	if pps == 0 || pps > nsPerSecond {
		return fmt.Errorf("rate limit for %s must be 1 to %d packets per second, got %d", cidr, nsPerSecond, pps)
	}
	if burst == 0 {
		return fmt.Errorf("rate limit for %s: burst must be at least 1", cidr)
	}
	return nil
}

func addRateLimit(m *ebpf.Map, cidr string, pps, burst uint32) error {
	if err := CheckRateLimit(cidr, pps, burst); err != nil {
		return err
	}
	key, err := ParseLPMKey(cidr)
	if err != nil {
		return err
	}
	if err := m.Put(&key, &dataplaneRateLimit{Nspp: nsPerSecond / pps, Burst: burst}); err != nil {
		return fmt.Errorf("adding rate limit for %s: %w", cidr, err)
	}
	return nil
}

// The map stores a gap in whole nanoseconds, so a PPS above ~31000 may read
// back slightly higher than it was set.
func readRateLimits(m *ebpf.Map) ([]RateLimit, error) {
	var (
		limits []RateLimit
		key    dataplaneIpv4LpmKey
		val    dataplaneRateLimit
	)
	it := m.Iterate()
	for it.Next(&key, &val) {
		limits = append(limits, RateLimit{
			Prefix: netip.PrefixFrom(netip.AddrFrom4(key.Data), int(key.Prefixlen)),
			PPS:    nsPerSecond / val.Nspp,
			Burst:  val.Burst,
		})
	}
	return limits, it.Err()
}

// ParseDomain builds the same key as block_dns in dataplane.c: the name as it
// is in a packet (7example3com), in lowercase and reversed.
func ParseDomain(domain string) (dataplaneDnsKey, error) {
	var (
		key  dataplaneDnsKey
		wire []byte
	)
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(domain), "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return key, fmt.Errorf("invalid domain %q: each part must be 1 to 63 characters", domain)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return key, fmt.Errorf("invalid domain %q: unexpected character %q", domain, c)
			}
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	// block_dns skips names that don't fit with their final 0 byte
	if len(wire) >= len(key.Name) {
		return key, fmt.Errorf("invalid domain %q: longer than %d characters", domain, len(key.Name)-2)
	}
	for i, c := range wire {
		key.Name[len(wire)-1-i] = c
	}
	key.Prefixlen = uint32(len(wire) * 8)
	return key, nil
}

// domainFromKey is the reverse of ParseDomain
func domainFromKey(key dataplaneDnsKey) string {
	var labels []string
	for end := int(key.Prefixlen / 8); end > 0; {
		n := int(key.Name[end-1]) // the label's length
		label := make([]byte, n)
		for i := range label {
			label[i] = key.Name[end-2-i]
		}
		labels = append(labels, string(label))
		end -= n + 1
	}
	return strings.Join(labels, ".")
}

func addDomain(m *ebpf.Map, domain string) error {
	key, err := ParseDomain(domain)
	if err != nil {
		return err
	}
	if err := m.Put(&key, &dataplaneRule{}); err != nil {
		return fmt.Errorf("adding %s: %w", domain, err)
	}
	return nil
}

func deleteDomain(m *ebpf.Map, domain string) error {
	key, err := ParseDomain(domain)
	if err != nil {
		return err
	}
	if err := m.Delete(&key); err != nil {
		return fmt.Errorf("deleting %s: %w", domain, err)
	}
	return nil
}

func readDomains(m *ebpf.Map) ([]DomainRule, error) {
	var (
		rules []DomainRule
		key   dataplaneDnsKey
		val   dataplaneRule
	)
	it := m.Iterate()
	for it.Next(&key, &val) {
		rules = append(rules, DomainRule{Domain: domainFromKey(key), Hits: val.Hits})
	}
	return rules, it.Err()
}

func writeConfig(m *ebpf.Map, c Config) error {
	raw := dataplaneConfig{}
	if c.DefaultDrop {
		raw.DefaultDrop = 1
	}
	return m.Put(uint32(0), &raw)
}

func readConfig(m *ebpf.Map) (Config, error) {
	var raw dataplaneConfig
	if err := m.Lookup(uint32(0), &raw); err != nil {
		return Config{}, err
	}
	return Config{DefaultDrop: raw.DefaultDrop != 0}, nil
}

func readStats(m *ebpf.Map) ([]Counter, error) {
	counters := make([]Counter, len(verdictNames))
	for i, name := range verdictNames {
		var perCPU []uint64
		if err := m.Lookup(uint32(i), &perCPU); err != nil {
			return nil, err
		}
		counters[i].Name = name
		for _, n := range perCPU {
			counters[i].Packets += n
		}
	}
	return counters, nil
}

// Up loads the dataplane and attaches it to an interface. It adds no rules:
// those come from AddRule and SetConfig.
func Up(ifname string) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock: %w", err)
	}
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		return fmt.Errorf("creating %s (is bpffs mounted?): %w", pinDir, err)
	}
	var objs dataplaneObjects
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}
	if err := loadDataplaneObjects(&objs, opts); err != nil {
		if errors.Is(err, ebpf.ErrMapIncompatible) {
			return fmt.Errorf("pinned maps are from another version, run down first: %w", err)
		}
		return fmt.Errorf("loading eBPF objects: %w", err)
	}
	defer objs.Close()
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return fmt.Errorf("getting interface %s: %w", ifname, err)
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
