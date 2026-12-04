// Package target validates scan targets (§8 "Input") and decides which
// resolved addresses may be contacted (§8 "SSRF protection").
package target

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// MaxHostLen is the maximum length of a hostname in its ASCII (punycode) form.
const MaxHostLen = 253

// MaxIPs is the most addresses scanned per domain (§8 "Timeouts").
const MaxIPs = 8

var (
	ErrEmpty        = errors.New("enter a domain name, for example example.com")
	ErrHasScheme    = errors.New("enter a hostname only, without http:// or https://")
	ErrHasPath      = errors.New("enter a hostname only, without a path or query")
	ErrHasPort      = errors.New("enter a hostname only, without a port number")
	ErrIsIP         = errors.New("enter a domain name, not an IP address")
	ErrTooLong      = fmt.Errorf("hostname is longer than %d characters", MaxHostLen)
	ErrSingleLabel  = errors.New("enter a fully qualified domain name, such as example.com")
	ErrSpecialUse   = errors.New("this name is reserved for private or special use and cannot be scanned")
	ErrInvalidLabel = errors.New("hostname contains an invalid label")
)

var idnaProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.ValidateLabels(true),
	idna.StrictDomainName(true),
	idna.Transitional(false),
)

// specialUseSuffixes are names that must never be scanned (RFC 6761, RFC 6762,
// RFC 8375, RFC 7686 and common private-use suffixes).
var specialUseSuffixes = []string{
	"localhost", "local", "test", "invalid", "example", "internal",
	"home.arpa", "onion", "lan", "intranet", "corp", "home", "localdomain",
	"in-addr.arpa", "ip6.arpa",
}

// NormalizeHost validates user input as a hostname and returns it in
// lower-case ASCII (punycode) form. It accepts Unicode (IDN) names.
func NormalizeHost(in string) (string, error) {
	s := strings.TrimSpace(in)
	if s == "" {
		return "", ErrEmpty
	}
	if strings.Contains(s, "://") {
		return "", ErrHasScheme
	}
	if strings.ContainsAny(s, "/?#@\\") {
		return "", ErrHasPath
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", ErrIsIP
	}
	if strings.Contains(s, ":") {
		return "", ErrHasPort
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) > 4*MaxHostLen { // cheap guard before IDNA processing
		return "", ErrTooLong
	}
	ascii, err := idnaProfile.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidLabel, err)
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > MaxHostLen {
		return "", ErrTooLong
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", ErrSingleLabel
	}
	for _, l := range labels {
		if !validLabel(l) {
			return "", ErrInvalidLabel
		}
	}
	// A purely numeric TLD means this is (an attempt at) an IPv4 literal
	// such as 127.1 or 0x7f.1.
	if isAllDigits(labels[len(labels)-1]) || strings.HasPrefix(labels[len(labels)-1], "0x") {
		return "", ErrIsIP
	}
	for _, suf := range specialUseSuffixes {
		if ascii == suf || strings.HasSuffix(ascii, "."+suf) {
			return "", ErrSpecialUse
		}
	}
	return ascii, nil
}

func validLabel(l string) bool {
	if len(l) == 0 || len(l) > 63 {
		return false
	}
	if l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		case c == '_' && i == 0: // e.g. _dmarc; harmless, rare in A records
		default:
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// blockedPrefixes lists every range a public scanner must never connect to:
// private, loopback, link-local, CGNAT, multicast, documentation, benchmark
// and reserved space for IPv4 and IPv6 (IANA special-purpose registries).
var blockedPrefixes = func() []netip.Prefix {
	list := []string{
		// IPv4
		"0.0.0.0/8",       // "this network"
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // CGNAT
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local (incl. cloud metadata 169.254.169.254)
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.31.196.0/24", // AS112-v4
		"192.52.193.0/24", // AMT
		"192.88.99.0/24",  // deprecated 6to4 relay anycast
		"192.168.0.0/16",  // private
		"192.175.48.0/24", // direct delegation AS112
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved (incl. 255.255.255.255)
		// IPv6
		"::/128",         // unspecified
		"::1/128",        // loopback
		"::ffff:0:0/96",  // IPv4-mapped (checked via the embedded IPv4 too)
		"::/96",          // deprecated IPv4-compatible
		"64:ff9b::/96",   // NAT64 well-known prefix
		"64:ff9b:1::/48", // local-use NAT64
		"100::/64",       // discard-only
		"2001::/23",      // IETF protocol assignments (Teredo, ORCHID, ...)
		"2001:db8::/32",  // documentation
		"2002::/16",      // 6to4 (embeds arbitrary IPv4)
		"3fff::/20",      // documentation (RFC 9637)
		"5f00::/16",      // SRv6 SIDs (RFC 9602)
		"fc00::/7",       // unique local
		"fe80::/10",      // link-local
		"fec0::/10",      // deprecated site-local
		"ff00::/8",       // multicast
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var globalUnicast6 = netip.MustParsePrefix("2000::/3")

// IsPublic reports whether addr is a globally routable unicast address that
// the scanner may connect to, and if not, why.
func IsPublic(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return false, "invalid address"
	}
	if addr.Zone() != "" {
		return false, "scoped address"
	}
	if addr.Is4In6() {
		if ok, why := IsPublic(addr.Unmap()); !ok {
			return false, why
		}
		return false, "IPv4-mapped IPv6 address"
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false, "reserved or private range " + p.String()
		}
	}
	// IANA allocates global unicast IPv6 only from 2000::/3; everything else
	// is reserved (e.g. ::ffff:0:0:0/96 IPv4-translated, 0100::/8, 4000::/3).
	if addr.Is6() && !globalUnicast6.Contains(addr) {
		return false, "not in the IPv6 global unicast range 2000::/3"
	}
	if !addr.IsGlobalUnicast() {
		return false, "not a global unicast address"
	}
	return true, ""
}

// Resolution is the outcome of resolving and screening a target.
type Resolution struct {
	Host    string
	Allowed []netip.Addr // public addresses to scan (pinned), at most MaxIPs
	Skipped []string     // addresses never contacted, with the reason
	Extra   int          // public addresses beyond MaxIPs that were not scanned
}

// ErrNoAddresses means the name did not resolve to any address.
var ErrNoAddresses = errors.New("the domain does not resolve to any IP address")

// ErrNotPublic means every resolved address was private or reserved.
var ErrNotPublic = errors.New("the domain resolves only to private or reserved addresses and cannot be scanned")

// Resolver is the subset of net.Resolver used here, so tests can stub it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Resolve looks up A and AAAA records for host and screens every address.
// The returned Allowed list is what the scanner must connect to: it never
// resolves the name again, which blocks DNS-rebinding tricks. When
// allowPrivate is set (local testing only) non-public addresses are kept.
func Resolve(ctx context.Context, r Resolver, host string, allowPrivate bool) (*Resolution, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, ErrNoAddresses
		}
		return nil, fmt.Errorf("DNS lookup failed: %w", err)
	}
	return Screen(host, addrs, allowPrivate)
}

// Screen applies the address policy to an already-resolved address list.
func Screen(host string, addrs []netip.Addr, allowPrivate bool) (*Resolution, error) {
	res := &Resolution{Host: host}
	seen := map[netip.Addr]bool{}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if seen[a] {
			continue
		}
		seen[a] = true
		if ok, why := IsPublic(a); !ok && !allowPrivate {
			res.Skipped = append(res.Skipped, a.String()+" ("+why+")")
			continue
		}
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	if len(v4)+len(v6) == 0 {
		if len(addrs) == 0 {
			return nil, ErrNoAddresses
		}
		return res, ErrNotPublic
	}
	slices.SortFunc(v4, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(v6, func(a, b netip.Addr) int { return a.Compare(b) })
	// Interleave IPv4 and IPv6 so a long v4 list does not crowd out v6.
	for i := 0; len(res.Allowed) < MaxIPs && (i < len(v4) || i < len(v6)); i++ {
		if i < len(v4) {
			res.Allowed = append(res.Allowed, v4[i])
		}
		if i < len(v6) && len(res.Allowed) < MaxIPs {
			res.Allowed = append(res.Allowed, v6[i])
		}
	}
	res.Extra = len(v4) + len(v6) - len(res.Allowed)
	return res, nil
}
