// Package httpprobe implements T8: one HEAD request on port 443 to read the
// Server header, plus classification of server software for the fix
// recommendations (§3.1).
package httpprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
)

// Platforms used by the recommendation table.
const (
	PlatformNginx    = "nginx"
	PlatformApache   = "apache"
	PlatformIIS      = "iis"
	PlatformGo       = "go"
	PlatformCDN      = "cdn"
	PlatformMail     = "mail"
	PlatformOpenSSH  = "openssh"
	PlatformDropbear = "dropbear"
	PlatformUnknown  = "unknown"
)

// Result of the HTTP fingerprint probe.
type Result struct {
	Server   string
	Platform string
	Vendor   string // e.g. "Cloudflare" for CDNs, "Postfix" for mail
	Via      string
	Probe    model.Probe
}

// Fingerprint sends one HEAD / request to host over a connection to the
// pinned address and classifies the response headers.
func Fingerprint(ctx context.Context, dial func(context.Context, netip.AddrPort) (net.Conn, error),
	addr netip.AddrPort, host, userAgent string, timeout time.Duration) Result {
	start := time.Now()
	res := Result{Platform: PlatformUnknown, Probe: model.Probe{ID: "T8", Name: "Server fingerprint",
		Offered: "HEAD / over HTTPS, User-Agent: " + userAgent}}
	defer func() { res.Probe.DurationMS = time.Since(start).Milliseconds() }()

	tr := &http.Transport{
		Proxy: nil, // never route through an environment proxy
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := dial(ctx, addr) // always the pinned IP, whatever the URL says
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		},
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  timeout,
		TLSHandshakeTimeout:    timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil {
		res.Probe.Result = err.Error()
		return res
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		res.Probe.Result = "no HTTP response: " + err.Error()
		return res
	}
	resp.Body.Close()
	res.Server = sanitize(resp.Header.Get("Server"))
	res.Platform, res.Vendor, res.Via = Classify(resp.Header)
	res.Probe.OK = true
	res.Probe.Result = fmt.Sprintf("HTTP %d; Server: %q", resp.StatusCode, res.Server)
	if res.Vendor != "" {
		res.Probe.Result += "; identified as " + res.Vendor + " (" + res.Via + ")"
	}
	return res
}

func sanitize(s string) string {
	if len(s) > 120 {
		s = s[:120]
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

type cdnRule struct {
	vendor string
	server []string // case-insensitive substrings of Server
	header []string // presence of any of these headers
}

var cdnRules = []cdnRule{
	{"Cloudflare", []string{"cloudflare"}, []string{"Cf-Ray"}},
	{"Akamai", []string{"akamaighost", "akamainetstorage"}, []string{"X-Akamai-Transformed", "Akamai-Grn"}},
	{"Amazon CloudFront", []string{"cloudfront"}, []string{"X-Amz-Cf-Id"}},
	{"Fastly", nil, []string{"X-Fastly-Request-Id"}},
	{"Google", []string{"gws", "esf", "gse", "google frontend", "sffe"}, nil},
	{"Azure Front Door", nil, []string{"X-Azure-Ref"}},
	{"Vercel", []string{"vercel"}, []string{"X-Vercel-Id"}},
	{"Netlify", []string{"netlify"}, []string{"X-Nf-Request-Id"}},
	{"Bunny CDN", []string{"bunnycdn"}, nil},
}

// Classify maps HTTP response headers to a platform.
func Classify(h http.Header) (platform, vendor, via string) {
	server := strings.ToLower(h.Get("Server"))
	for _, r := range cdnRules {
		for _, s := range r.server {
			if server == s || strings.HasPrefix(server, s) {
				return PlatformCDN, r.vendor, "Server header"
			}
		}
		for _, hd := range r.header {
			if h.Get(hd) != "" {
				return PlatformCDN, r.vendor, hd + " header"
			}
		}
	}
	if strings.Contains(h.Get("X-Served-By"), "cache-") && strings.Contains(strings.ToLower(h.Get("Via")), "varnish") {
		return PlatformCDN, "Fastly", "X-Served-By/Via headers"
	}
	switch {
	case strings.Contains(server, "nginx"), strings.Contains(server, "openresty"), strings.Contains(server, "tengine"):
		return PlatformNginx, "nginx", "Server header"
	case strings.HasPrefix(server, "apache"):
		return PlatformApache, "Apache httpd", "Server header"
	case strings.HasPrefix(server, "microsoft-iis"):
		return PlatformIIS, "Microsoft IIS", "Server header"
	case strings.HasPrefix(server, "caddy"):
		return PlatformGo, "Caddy (Go)", "Server header"
	}
	return PlatformUnknown, "", ""
}

// ClassifyGreeting maps a mail server's greeting line to a platform.
func ClassifyGreeting(line string) (platform, vendor string) {
	l := strings.ToLower(line)
	for _, v := range []struct{ key, name string }{
		{"postfix", "Postfix"}, {"exim", "Exim"}, {"dovecot", "Dovecot"},
		{"microsoft esmtp", "Microsoft Exchange"}, {"microsoft exchange", "Microsoft Exchange"},
		{"cyrus", "Cyrus"}, {"courier", "Courier"}, {"zimbra", "Zimbra"},
	} {
		if strings.Contains(l, v.key) {
			if strings.HasPrefix(v.name, "Microsoft") {
				return PlatformIIS, v.name // Schannel-based, same advice as IIS
			}
			return PlatformMail, v.name
		}
	}
	if line != "" {
		return PlatformMail, ""
	}
	return PlatformUnknown, ""
}
