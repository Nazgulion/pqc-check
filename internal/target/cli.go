package target

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// CLITarget is a target as typed on the command line.
type CLITarget struct {
	Host string     // lower-case ASCII host name, or the IP address as text
	IP   netip.Addr // set when the target is an IP address
	Port uint16     // port from a URL or host:port; 0 when none was given
}

// IsIP reports whether the target is an IP address rather than a name.
func (t CLITarget) IsIP() bool { return t.IP.IsValid() }

// ErrBadPort means the port part is not a number from 1 to 65535.
var ErrBadPort = errors.New("invalid port")

// ParseCLI accepts what people paste on a command line: a host name, an IP
// address, host:port, or a URL (scheme, credentials, path and query are
// dropped). Unlike NormalizeHost, which is the policy of a public scanning
// service, it accepts IP addresses and internal or single-label names: a
// locally run tool is often pointed at the user's own internal servers.
func ParseCLI(in string) (CLITarget, error) {
	s := strings.TrimSpace(in)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if s == "" {
		return CLITarget{}, ErrEmpty
	}

	host, portStr := s, ""
	switch {
	case strings.HasPrefix(s, "["): // [IPv6] or [IPv6]:port
		end := strings.Index(s, "]")
		if end < 0 {
			return CLITarget{}, fmt.Errorf("%w: missing ]", ErrInvalidLabel)
		}
		host, portStr = s[1:end], s[end+1:]
		if portStr != "" {
			if !strings.HasPrefix(portStr, ":") {
				return CLITarget{}, fmt.Errorf("%w: unexpected text after ]", ErrInvalidLabel)
			}
			portStr = portStr[1:]
		}
	case strings.Count(s, ":") == 1: // name:port or IPv4:port
		host, portStr, _ = strings.Cut(s, ":")
	}

	var t CLITarget
	if portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p == 0 {
			return CLITarget{}, fmt.Errorf("%w %q", ErrBadPort, portStr)
		}
		t.Port = uint16(p)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		t.IP = ip.Unmap()
		t.Host = t.IP.String()
		return t, nil
	}

	host = strings.TrimSuffix(host, ".")
	if len(host) > 4*MaxHostLen {
		return CLITarget{}, ErrTooLong
	}
	ascii, err := idnaProfile.ToASCII(host)
	if err != nil {
		return CLITarget{}, fmt.Errorf("%w: %v", ErrInvalidLabel, err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > MaxHostLen {
		return CLITarget{}, ErrTooLong
	}
	labels := strings.Split(ascii, ".")
	for _, l := range labels {
		if !validLabel(l) {
			return CLITarget{}, ErrInvalidLabel
		}
	}
	if last := labels[len(labels)-1]; isAllDigits(last) || strings.HasPrefix(last, "0x") {
		return CLITarget{}, fmt.Errorf("%w: looks like an incomplete IP address", ErrIsIP)
	}
	t.Host = ascii
	return t, nil
}
