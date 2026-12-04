package target

import (
	"errors"
	"testing"
)

func TestParseCLI(t *testing.T) {
	ok := []struct {
		in   string
		host string
		ip   bool
		port uint16
	}{
		{"example.com", "example.com", false, 0},
		{"  Example.COM. ", "example.com", false, 0},
		{"https://example.com/some/path?q=1#x", "example.com", false, 0},
		{"https://user:pw@example.com:8443/", "example.com", false, 8443},
		{"example.com:993", "example.com", false, 993},
		{"bücher.example", "xn--bcher-kva.example", false, 0},
		{"intranet", "intranet", false, 0},
		{"git.corp.internal", "git.corp.internal", false, 0},
		{"10.0.0.5", "10.0.0.5", true, 0},
		{"10.0.0.5:2222", "10.0.0.5", true, 2222},
		{"2001:db8::1", "2001:db8::1", true, 0},
		{"[2001:db8::1]:443", "2001:db8::1", true, 443},
		{"https://[2001:db8::1]/", "2001:db8::1", true, 0},
		{"::ffff:192.0.2.1", "192.0.2.1", true, 0},
	}
	for _, c := range ok {
		got, err := ParseCLI(c.in)
		if err != nil {
			t.Errorf("ParseCLI(%q): unexpected error %v", c.in, err)
			continue
		}
		if got.Host != c.host || got.IsIP() != c.ip || got.Port != c.port {
			t.Errorf("ParseCLI(%q) = %+v, want host %q ip %v port %d", c.in, got, c.host, c.ip, c.port)
		}
	}

	bad := []struct {
		in   string
		want error
	}{
		{"", ErrEmpty},
		{"https://", ErrEmpty},
		{"example.com:0", ErrBadPort},
		{"example.com:70000", ErrBadPort},
		{"example.com:https", ErrBadPort},
		{"[2001:db8::1", ErrInvalidLabel},
		{"exa mple.com", ErrInvalidLabel},
		{"-bad.example.com", ErrInvalidLabel},
		{"127.1", ErrIsIP},
	}
	for _, c := range bad {
		if _, err := ParseCLI(c.in); !errors.Is(err, c.want) {
			t.Errorf("ParseCLI(%q) error = %v, want %v", c.in, err, c.want)
		}
	}
}
