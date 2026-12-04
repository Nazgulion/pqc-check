package target

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	ok := map[string]string{
		"example.com":          "example.com",
		"  WWW.Example.COM.  ": "www.example.com",
		"bücher.example":       "", // .example is reserved
		"bücher.de":            "xn--bcher-kva.de",
		"a-b.c-d.co.uk":        "a-b.c-d.co.uk",
	}
	for in, want := range ok {
		got, err := NormalizeHost(in)
		if want == "" {
			if err == nil {
				t.Errorf("%q: want error, got %q", in, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q → %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "https://example.com", "example.com/", "example.com:443", "user@example.com",
		"127.0.0.1", "[::1]", "::1", "localhost", "foo.localhost", "printer.local", "x.internal", "com",
		"-bad.com", "bad-.com", "ex ample.com", "exa_mple.com", "127.1", "0x7f.1", "a..com",
		strings.Repeat("a", 64) + ".com", strings.Repeat("abcdefghi.", 26) + "com"}
	for _, in := range bad {
		if got, err := NormalizeHost(in); err == nil {
			t.Errorf("%q: want error, got %q", in, got)
		}
	}
}

func TestIsPublic(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "255.255.255.255", "240.0.0.1", "192.0.2.10", "198.51.100.1", "203.0.113.10",
		"198.18.0.1", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::10",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "2001::1", "3fff::1",
		// outside 2000::/3: IPv4-translated (SIIT), unassigned and reserved space
		"::ffff:0:a00:1", "::ffff:0:808:808", "::2:3:4:5", "1::1", "100::1", "4000::1", "e000::1"}
	for _, s := range blocked {
		if ok, _ := IsPublic(netip.MustParseAddr(s)); ok {
			t.Errorf("%s should be blocked", s)
		}
	}
	allowed := []string{"1.1.1.1", "104.16.132.229", "8.8.8.8", "2606:4700::6810:84e5", "2a00:1450:4001::1", "2001:4860:4860::8888"}
	for _, s := range allowed {
		if ok, why := IsPublic(netip.MustParseAddr(s)); !ok {
			t.Errorf("%s should be allowed (%s)", s, why)
		}
	}
}

func TestScreen(t *testing.T) {
	var addrs []netip.Addr
	for i := 1; i <= 10; i++ {
		addrs = append(addrs, netip.AddrFrom4([4]byte{1, 1, 1, byte(i)}))
	}
	addrs = append(addrs, netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("10.0.0.1"))
	r, err := Screen("x.com", addrs, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Allowed) != MaxIPs || r.Extra != 3 || len(r.Skipped) != 1 {
		t.Errorf("allowed %d extra %d skipped %v", len(r.Allowed), r.Extra, r.Skipped)
	}
	if r.Allowed[1].String() != "2606:4700::1" {
		t.Errorf("IPv6 should be interleaved early: %v", r.Allowed)
	}
	if _, err := Screen("x.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, false); err != ErrNotPublic {
		t.Errorf("want ErrNotPublic, got %v", err)
	}
}
