package controlplane

// State machine management helpers for control plane
import (
	"bytes"
	"errors"
	"fmt"
	dp "github.com/Meh-Mehul/Snowfall/snowctl/dataplane"
	"go.yaml.in/yaml/v3"
	"io"
	"os"
	"path/filepath"
)

// Yes, we store it in a FILE
var statePath = "/var/lib/snowfall/state.yaml"

var errNoState = errors.New("no state set, run: snowctl apply -f <file>")

// and i ripped off kube's spec
const (
	apiVersion       = "snowfall/v1"
	kind             = "Firewall"
	defaultInterface = "eth0"
)

type State struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Spec       Spec   `yaml:"spec"`
}

type Spec struct {
	Interface   string      `yaml:"interface"` // eth0 is default
	DefaultDrop bool        `yaml:"defaultDrop"`
	Allow       []string    `yaml:"allow"`
	Block       []string    `yaml:"block"`
	Ports       []Port      `yaml:"ports"`
	RateLimits  []RateLimit `yaml:"rateLimits"`
	Domains     []string    `yaml:"domains"`
}

type Port struct {
	Protocol string `yaml:"protocol"` // tcp, udp or icmp
	Port     uint16 `yaml:"port"`     // the whole protocol if left out
}

type RateLimit struct {
	Source string `yaml:"source"`
	PPS    uint32 `yaml:"pps"`
	Burst  uint32 `yaml:"burst"`
}

// from the RFCs
var protocols = map[string]uint8{"icmp": 1, "tcp": 6, "udp": 17}

// parseState reads and checks a YAML file. An empty file is a valid state
// without any rules.
func parseState(data []byte) (State, error) {
	var s State
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // a misspelled field is an error, not ignored
	err := dec.Decode(&s)
	if err != nil && !errors.Is(err, io.EOF) {
		return State{}, err
	}
	if err == nil {
		if err := dec.Decode(new(State)); !errors.Is(err, io.EOF) {
			return State{}, errors.New("only one YAML document per file is supported")
		}
		if err := s.validate(); err != nil {
			return State{}, err
		}
	}
	if s.Spec.Interface == "" {
		s.Spec.Interface = defaultInterface
	}
	return s, nil
}

// validate returns every mistake at once
func (s State) validate() error {
	var errs []error
	check := func(field string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", field, err))
		}
	}
	if s.APIVersion != apiVersion {
		check("apiVersion", fmt.Errorf("must be %q, got %q", apiVersion, s.APIVersion))
	}
	if s.Kind != kind {
		check("kind", fmt.Errorf("must be %q, got %q", kind, s.Kind))
	}
	for i, cidr := range s.Spec.Allow {
		_, err := dp.ParseLPMKey(cidr)
		check(fmt.Sprintf("spec.allow[%d]", i), err)
	}
	for i, cidr := range s.Spec.Block {
		_, err := dp.ParseLPMKey(cidr)
		check(fmt.Sprintf("spec.block[%d]", i), err)
	}
	for i, p := range s.Spec.Ports {
		field := fmt.Sprintf("spec.ports[%d]", i)
		if proto, ok := protocols[p.Protocol]; ok {
			check(field, dp.CheckPortRule(proto, p.Port))
		} else {
			check(field, fmt.Errorf("protocol must be tcp, udp or icmp, got %q", p.Protocol))
		}
	}
	for i, r := range s.Spec.RateLimits {
		check(fmt.Sprintf("spec.rateLimits[%d]", i), dp.CheckRateLimit(r.Source, r.PPS, r.Burst))
	}
	for i, d := range s.Spec.Domains {
		_, err := dp.ParseDomain(d)
		check(fmt.Sprintf("spec.domains[%d]", i), err)
	}
	return errors.Join(errs...)
}

func saveState(data []byte) error {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath)
}

func readStateFile() ([]byte, error) {
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoState
	}
	return data, err
}

func loadState() (State, error) {
	data, err := readStateFile()
	if err != nil {
		return State{}, err
	}
	s, err := parseState(data)
	if err != nil {
		return State{}, fmt.Errorf("%s: %w", statePath, err)
	}
	return s, nil
}

func (s State) writeRules() error {
	for _, cidr := range s.Spec.Allow {
		if err := dp.AddRule(dp.Allowlist, cidr); err != nil {
			return err
		}
	}
	for _, cidr := range s.Spec.Block {
		if err := dp.AddRule(dp.Blocklist, cidr); err != nil {
			return err
		}
	}
	for _, p := range s.Spec.Ports {
		if err := dp.AddPortRule(protocols[p.Protocol], p.Port); err != nil {
			return err
		}
	}
	for _, r := range s.Spec.RateLimits {
		if err := dp.AddRateLimit(r.Source, r.PPS, r.Burst); err != nil {
			return err
		}
	}
	for _, d := range s.Spec.Domains {
		if err := dp.AddDomain(d); err != nil {
			return err
		}
	}
	// last, so that the allowlist is in place before anything is dropped
	return dp.SetConfig(dp.Config{DefaultDrop: s.Spec.DefaultDrop})
}
