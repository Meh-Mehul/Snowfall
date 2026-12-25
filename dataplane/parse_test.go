package dataplane

import (
	"strings"
	"testing"
)

func TestParseLPMKey(t *testing.T) {
	good := map[string]dataplaneIpv4LpmKey{
		"1.2.3.4":    {Prefixlen: 32, Data: [4]uint8{1, 2, 3, 4}},
		"1.1.0.0/16": {Prefixlen: 16, Data: [4]uint8{1, 1, 0, 0}},
		"10.1.2.3/8": {Prefixlen: 8, Data: [4]uint8{10, 0, 0, 0}},
	}
	for in, want := range good {
		if got, err := ParseLPMKey(in); err != nil || got != want {
			t.Errorf("%q: got %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "hello", "1.2.3.4/33", "::1", "::1/64"} {
		if _, err := ParseLPMKey(in); err == nil {
			t.Errorf("%q: expected an error", in)
		}
	}
}

func TestParseDomain(t *testing.T) {
	key, err := ParseDomain("Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	want := "moc\x03elpmaxe\x07"
	if got := string(key.Name[:key.Prefixlen/8]); got != want {
		t.Errorf("key: got %q, want %q", got, want)
	}

	longest := strings.Repeat("a", 58) + ".com" // 62 characters
	for _, d := range []string{"com", "example.com", "a.b-c.x_1.org", longest} {
		key, err := ParseDomain(d)
		if err != nil {
			t.Errorf("%s: %s", d, err)
		} else if got := domainFromKey(key); got != d {
			t.Errorf("round trip: got %q, want %q", got, d)
		}
	}

	for _, d := range []string{"", ".", "a..com", "*.example.com", "exa mple.com", "ex\u00e4mple.com", "a" + longest, strings.Repeat("a", 64)} {
		if _, err := ParseDomain(d); err == nil {
			t.Errorf("%q: expected an error", d)
		}
	}
}
