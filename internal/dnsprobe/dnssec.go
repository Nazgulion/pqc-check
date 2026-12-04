// Package dnsprobe implements D2: which DNSSEC algorithm signs the zone.
// (D1, A/AAAA resolution, is done by the target package so the result can
// be screened and pinned before anything connects.)
package dnsprobe

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Nazgulion/pqc-check/internal/model"
)

// RSA-based DNSSEC algorithms.
var rsaAlgs = map[int]bool{1: true, 5: true, 7: true, 8: true, 10: true}

// IsRSAAlg reports whether a DNSSEC algorithm number is RSA-based.
func IsRSAAlg(a int) bool { return rsaAlgs[a] }

// AlgName renders a DNSSEC algorithm number.
func AlgName(a int) string {
	if n, ok := dns.AlgorithmToString[uint8(a)]; ok {
		return fmt.Sprintf("%s (%d)", n, a)
	}
	return fmt.Sprintf("algorithm %d", a)
}

// Result of the DNSSEC probe.
type Result struct {
	Alg   *int // KSK algorithm (or first key's), nil if the zone is unsigned
	Algs  []int
	Zone  string
	Probe model.Probe
	Gap   string
}

// DefaultServers returns the resolvers to query: the system's, then public
// fallbacks (systemd's stub resolver and some home routers mangle DNSKEY).
func DefaultServers() []string {
	var out []string
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
		for _, s := range cfg.Servers {
			out = append(out, net.JoinHostPort(s, cfg.Port))
		}
	}
	return append(out, "1.1.1.1:53", "8.8.8.8:53")
}

// DNSSEC finds the zone apex for host and reads its DNSKEY algorithms.
func DNSSEC(ctx context.Context, host string, servers []string) (r Result) {
	start := time.Now()
	r = Result{Probe: model.Probe{ID: "D2", Name: "DNSSEC algorithm", Offered: "SOA + DNSKEY queries for the zone of " + host}}
	defer func() { r.Probe.DurationMS = time.Since(start).Milliseconds() }()
	if len(servers) == 0 {
		servers = DefaultServers()
	}
	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		zone, keys, err := lookup(ctx, srv, host)
		if err != nil {
			lastErr = err
			continue
		}
		r.Zone = zone
		r.Probe.OK = true
		if len(keys) == 0 {
			r.Probe.Result = fmt.Sprintf("zone %s has no DNSKEY records (not DNSSEC-signed) [via %s]", zone, srv)
			return r
		}
		var ksk *int
		for _, k := range keys {
			a := int(k.Algorithm)
			if !slices.Contains(r.Algs, a) {
				r.Algs = append(r.Algs, a)
			}
			if k.Flags&dns.SEP != 0 && ksk == nil {
				ksk = &a
			}
		}
		if ksk == nil {
			a := r.Algs[0]
			ksk = &a
		}
		r.Alg = ksk
		names := make([]string, len(r.Algs))
		for i, a := range r.Algs {
			names[i] = AlgName(a)
		}
		r.Probe.Result = fmt.Sprintf("zone %s: %d DNSKEY record(s), algorithm %s [via %s]", zone, len(keys), strings.Join(names, ", "), srv)
		return r
	}
	r.Probe.Error = true
	r.Probe.Result = "DNSSEC lookup failed"
	if lastErr != nil {
		r.Probe.Result += ": " + lastErr.Error()
	}
	r.Gap = "DNSSEC algorithm could not be determined (" + r.Probe.Result + ")"
	return r
}

func exchange(ctx context.Context, srv, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, false)
	c := &dns.Client{Timeout: 4 * time.Second}
	resp, err := exchangeOnce(ctx, c, m, srv)
	if err == nil && resp.Truncated {
		c.Net = "tcp"
		resp, err = exchangeOnce(ctx, c, m, srv)
	}
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("%s query for %s: %s", dns.TypeToString[qtype], name, dns.RcodeToString[resp.Rcode])
	}
	return resp, nil
}

// exchangeOnce is dns.Client.ExchangeContext, except that cancelling ctx
// aborts the exchange at once (miekg/dns only honours the ctx deadline).
func exchangeOnce(ctx context.Context, c *dns.Client, m *dns.Msg, srv string) (*dns.Msg, error) {
	co, err := c.DialContext(ctx, srv)
	if err != nil {
		return nil, err
	}
	defer co.Close()
	stop := context.AfterFunc(ctx, func() { _ = co.Close() })
	defer stop()
	resp, _, err := c.ExchangeWithConnContext(ctx, m, co)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return resp, err
}

// lookup walks up from host to find the zone apex (the first name that owns
// an SOA record itself; a CNAME'd name never does, so a CDN's zone is not
// mistaken for the domain's), then reads that zone's DNSKEY RRset.
func lookup(ctx context.Context, srv, host string) (string, []*dns.DNSKEY, error) {
	labels := dns.SplitDomainName(host)
	zone := ""
	for i := 0; i < len(labels)-1 && zone == ""; i++ {
		name := dns.Fqdn(strings.Join(labels[i:], "."))
		resp, err := exchange(ctx, srv, name, dns.TypeSOA)
		if err != nil {
			return "", nil, err
		}
		for _, rr := range resp.Answer {
			if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, name) {
				zone = name
				break
			}
		}
	}
	if zone == "" {
		return "", nil, fmt.Errorf("no zone apex found for %s", host)
	}
	resp, err := exchange(ctx, srv, zone, dns.TypeDNSKEY)
	if err != nil {
		return "", nil, err
	}
	var keys []*dns.DNSKEY
	for _, rr := range resp.Answer {
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, k)
		}
	}
	return strings.TrimSuffix(zone, "."), keys, nil
}
