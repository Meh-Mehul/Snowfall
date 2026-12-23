package dataplane

import "testing"

func TestParseLPMKey(t *testing.T) {
	good := map[string]dataplaneIpv4LpmKey{
		"1.2.3.4":    {Prefixlen: 32, Data: [4]uint8{1, 2, 3, 4}},
		"1.1.0.0/16": {Prefixlen: 16, Data: [4]uint8{1, 1, 0, 0}},
		"10.1.2.3/8": {Prefixlen: 8, Data: [4]uint8{10, 0, 0, 0}},
	}
	for in, want := range good {
		if got, err := parseLPMKey(in); err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "hello", "1.2.3.4/33", "::1", "::1/64"} {
		if _, err := parseLPMKey(in); err == nil {
			t.Errorf("%q: expected an error", in)
		}
	}
}
