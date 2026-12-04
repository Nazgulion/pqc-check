// Package scan orchestrates one domain scan: every pinned IP × fixed port,
// DNSSEC, scoring and progress events.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/Nazgulion/pqc-check/internal/dnsprobe"
	"github.com/Nazgulion/pqc-check/internal/httpprobe"
	"github.com/Nazgulion/pqc-check/internal/sshprobe"
	"github.com/Nazgulion/pqc-check/internal/tlsprobe"
	"github.com/Nazgulion/pqc-check/model"
	"github.com/Nazgulion/pqc-check/netx"
	"github.com/Nazgulion/pqc-check/score"
	"github.com/Nazgulion/pqc-check/target"
)

// Version of the pqc-check scanner. Release builds set it with
// -ldflags "-X github.com/Nazgulion/pqc-check/scan.Version=1.2.3".
var Version = "dev"

const modulePath = "github.com/Nazgulion/pqc-check"

// Without the -X flag, Go's build info still records the module version:
// as the main module after `go install module@version`, or as a dependency
// when another program imports this package.
func init() {
	if Version != "dev" {
		return
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	v := ""
	if bi.Main.Path == modulePath {
		v = bi.Main.Version
	}
	for _, d := range bi.Deps {
		if d.Path == modulePath {
			v = d.Version
			if d.Replace != nil {
				v = d.Replace.Version // "" for a local directory
			}
		}
	}
	if v != "" && v != "(devel)" {
		Version = strings.TrimPrefix(v, "v")
	}
}

// Default ports. The CLI's --tls-ports and --ssh-port replace them.
var (
	StandardTLSPorts = []uint16{443}
	ExtendedTLSPorts = []uint16{443, 8443, 465, 993, 995}
	SSHPort          = uint16(22)
)

// Config holds scanner-wide settings.
type Config struct {
	Dialer           *netx.Dialer
	HandshakeTimeout time.Duration // §8: 10 s
	ScanTimeout      time.Duration // §8: 90 s
	ContactURL       string        // shown in the User-Agent and SSH banner

	// How the scanner introduces itself to scanned servers and in results.
	// Zero values mean pqc-check's own identity ("pqc-check/1.2.3",
	// "SSH-2.0-PQCCheck_1.2.3"). A program that embeds the scanner sets its
	// own, e.g. Name "PQC-Inspector", AppVersion "2.0.0".
	Name            string   // User-Agent product token and result "scanner" name
	SSHName         string   // SSH software name; default: Name without '-' and spaces
	AppVersion      string   // version shown with Name; default Version
	DNSServers      []string // for DNSSEC; nil = system + public fallback
	FetchSSHHostKey bool     // S3
	SkipDNSSEC      bool
	DisableSSH      bool

	// Ports chosen on the command line; nil / 0 means the defaults.
	TLSPortsOverride []uint16
	SSHPortOverride  uint16
}

// Scanner runs scans.
type Scanner struct{ cfg Config }

// New returns a Scanner with defaults applied.
func New(cfg Config) *Scanner {
	if cfg.Dialer == nil {
		cfg.Dialer = netx.NewDialer(false)
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.ScanTimeout == 0 {
		cfg.ScanTimeout = 90 * time.Second
	}
	if cfg.Name == "" {
		cfg.Name, cfg.SSHName = "pqc-check", "PQCCheck"
	}
	if cfg.SSHName == "" {
		cfg.SSHName = strings.NewReplacer("-", "", " ", "").Replace(cfg.Name)
	}
	if cfg.AppVersion == "" {
		cfg.AppVersion = Version
	}
	return &Scanner{cfg: cfg}
}

// scannerName is the result's "scanner" field: the program and its version,
// plus the engine version when the scanner is embedded in another program.
func (s *Scanner) scannerName() string {
	n := strings.ToLower(s.cfg.Name) + " " + s.cfg.AppVersion
	if s.cfg.Name != "pqc-check" {
		n += " (pqc-check " + Version + ")"
	}
	return n
}

// UserAgent identifies the scanner in HTTP requests.
func (s *Scanner) UserAgent() string {
	ua := s.cfg.Name + "/" + s.cfg.AppVersion
	if s.cfg.ContactURL != "" {
		ua += " (+" + s.cfg.ContactURL + ")"
	}
	return ua
}

// SSHBanner identifies the scanner to SSH servers (RFC 4253 §4.2).
func (s *Scanner) SSHBanner() string {
	// RFC 4253 §4.2: the software version may not contain spaces or '-'.
	b := "SSH-2.0-" + s.cfg.SSHName + "_" + strings.NewReplacer("-", ".", " ", "_").Replace(s.cfg.AppVersion)
	if s.cfg.ContactURL != "" {
		b += " scanner +" + s.cfg.ContactURL
	}
	return b
}

// Request is one scan to run. Resolution must come from target.Resolve:
// the scanner connects only to its Allowed addresses.
type Request struct {
	ScanID     string
	Target     string
	Sector     string
	Extended   bool
	Resolution *target.Resolution
}

// Event is a progress event (§6: dns_done, endpoint_started, endpoint_done, complete).
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// EndpointRef identifies an endpoint in events.
type EndpointRef struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// EndpointDone summarises a finished endpoint for the progress view.
type EndpointDone struct {
	EndpointRef
	Status     string `json:"status"`
	StatusText string `json:"status_text,omitempty"`
	Grade      string `json:"grade,omitempty"`
	PQC        *bool  `json:"pqc,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type job struct {
	ip    netip.Addr
	port  uint16
	proto string
}

// Run executes the scan. emit may be nil.
func (s *Scanner) Run(parent context.Context, req Request, emit func(Event)) *model.ScanResult {
	if emit == nil {
		emit = func(Event) {}
	}
	ctx, cancel := context.WithTimeout(parent, s.cfg.ScanTimeout)
	defer cancel()

	started := time.Now().UTC()
	profile := "standard"
	if req.Extended {
		profile = "extended"
	}
	if s.cfg.TLSPortsOverride != nil || s.cfg.SSHPortOverride != 0 {
		profile = "custom"
	}
	res := &model.ScanResult{
		ScanID: req.ScanID, Target: req.Target, Sector: req.Sector, Ports: profile,
		StartedAt: &started, Status: model.StatusRunning, Scanner: s.scannerName(),
		Endpoints: []model.Endpoint{}, Findings: []model.Finding{}, Gaps: []string{},
	}
	rz := req.Resolution
	var scanIPs, unroutable []netip.Addr
	for _, ip := range rz.Allowed {
		res.DNS.IPs = append(res.DNS.IPs, ip.String())
		if netx.Routable(ip) {
			scanIPs = append(scanIPs, ip)
		} else {
			unroutable = append(unroutable, ip)
		}
	}
	res.DNS.SkippedIPs = rz.Skipped
	for _, sk := range rz.Skipped {
		res.Gaps = append(res.Gaps, "not scanned: "+sk)
	}
	if len(unroutable) > 0 {
		var list []string
		for _, ip := range unroutable {
			list = append(list, ip.String())
			res.DNS.SkippedIPs = append(res.DNS.SkippedIPs, ip.String()+" (no route from the scanner)")
		}
		res.Gaps = append(res.Gaps, "not scanned (the scanner has no route to these addresses, usually missing IPv6 connectivity): "+strings.Join(list, ", "))
	}
	if rz.Extra > 0 {
		res.Gaps = append(res.Gaps, fmt.Sprintf("the domain has %d more addresses; only the first %d were scanned", rz.Extra, target.MaxIPs))
	}
	d1 := model.Probe{ID: "D1", Name: "A/AAAA resolution", Offered: "A + AAAA lookup for " + req.Target,
		Result: fmt.Sprintf("%d address(es): %s", len(rz.Allowed), strings.Join(res.DNS.IPs, ", ")), OK: true}
	if _, err := netip.ParseAddr(req.Target); err == nil {
		d1.Offered, d1.Result = "none: the target is an IP address", "scanning "+req.Target+" directly"
	}
	res.DNS.Probes = append(res.DNS.Probes, d1)

	tlsPorts := StandardTLSPorts
	if req.Extended {
		tlsPorts = ExtendedTLSPorts
	}
	if s.cfg.TLSPortsOverride != nil {
		tlsPorts = s.cfg.TLSPortsOverride
	}
	sshPort := SSHPort
	if s.cfg.SSHPortOverride != 0 {
		sshPort = s.cfg.SSHPortOverride
	}
	var jobs []job
	for _, ip := range scanIPs {
		for _, p := range tlsPorts {
			jobs = append(jobs, job{ip, p, "tls"})
		}
		if !s.cfg.DisableSSH {
			jobs = append(jobs, job{ip, sshPort, "ssh"})
		}
	}
	planned := make([]EndpointRef, len(jobs))
	for i, j := range jobs {
		planned[i] = EndpointRef{j.ip.String(), int(j.port), j.proto}
	}
	emit(Event{"dns_done", map[string]any{"ips": res.DNS.IPs, "skipped_ips": rz.Skipped, "endpoints": planned}})

	// D2 runs alongside the endpoint probes.
	var dnssec dnsprobe.Result
	var dnsWG sync.WaitGroup
	if !s.cfg.SkipDNSSEC {
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			defer recoverAs("DNSSEC probe", req.Target, func() {
				dnssec = dnsprobe.Result{
					Probe: model.Probe{ID: "D2", Name: "DNSSEC algorithm", Error: true, Result: "the scanner failed internally while running this probe"},
					Gap:   "DNSSEC algorithm could not be determined (internal scanner error)",
				}
			})
			testHook("dnssec")
			dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
			defer dcancel()
			dnssec = dnsprobe.DNSSEC(dctx, req.Target, s.cfg.DNSServers)
		}()
	}

	endpoints := make([]model.Endpoint, len(jobs))
	gapsPer := make([][]string, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ref := planned[i]
			defer recoverAs("endpoint probe", ref.IP, func() {
				ep := model.Endpoint{IP: ref.IP, Port: ref.Port, Protocol: ref.Protocol, Status: model.EndpointError,
					Findings: []model.Finding{}, Probes: []model.Probe{}}
				endpoints[i] = ep
				gapsPer[i] = []string{gapText(j, ep.Key(), "the scanner failed internally while probing this endpoint")}
			})
			emit(Event{"endpoint_started", ref})
			testHook("endpoint")
			ep, gaps := s.probeEndpoint(ctx, req.Target, j)
			endpoints[i], gapsPer[i] = ep, gaps
			emit(Event{"endpoint_done", summarize(ep)})
		}()
	}
	wg.Wait()
	dnsWG.Wait()
	inheritCDN(endpoints)

	// DNS results.
	if !s.cfg.SkipDNSSEC {
		res.DNS.Probes = append(res.DNS.Probes, dnssec.Probe)
		res.DNS.DNSSECAlg, res.DNS.DNSSECAlgs, res.DNS.DNSSECZone = dnssec.Alg, dnssec.Algs, dnssec.Zone
		if dnssec.Gap != "" {
			res.Gaps = append(res.Gaps, dnssec.Gap)
		}
		res.Findings = append(res.Findings, score.DNS(res.DNS, dnsprobe.IsRSAAlg)...)
	}

	res.Endpoints = endpoints
	for _, g := range gapsPer {
		res.Gaps = append(res.Gaps, g...)
	}
	if parent.Err() == nil && ctx.Err() != nil {
		res.Gaps = append(res.Gaps, fmt.Sprintf("the scan hit its %s time limit; some probes did not finish", s.cfg.ScanTimeout))
	}
	score.Finalize(res)

	finished := time.Now().UTC()
	res.FinishedAt = &finished
	switch {
	case res.Summary.Endpoints == 0:
		res.Status = model.StatusFailed
		res.Error = "No TLS or SSH service could be reached on " + req.Target + "."
	case len(res.Gaps) > 0:
		res.Status = model.StatusDegraded
	default:
		res.Status = model.StatusComplete
	}
	emit(Event{"complete", map[string]any{"status": res.Status, "grade": res.Grade}})
	return res
}

func (s *Scanner) probeEndpoint(ctx context.Context, host string, j job) (model.Endpoint, []string) {
	start := time.Now()
	addr := netip.AddrPortFrom(j.ip, j.port)
	ep := model.Endpoint{IP: j.ip.String(), Port: int(j.port), Protocol: j.proto, Findings: []model.Finding{}, Probes: []model.Probe{}}
	var gaps []string
	label := ep.Key()

	switch j.proto {
	case "tls":
		r := tlsprobe.Probe(ctx, tlsprobe.Env{Dial: s.cfg.Dialer.Dial, ConnectTimeout: s.cfg.Dialer.ConnectTimeout,
			HandshakeTimeout: s.cfg.HandshakeTimeout}, addr, host)
		ep.Status, ep.TLS, ep.Probes = r.Status, r.TLS, r.Probes
		gaps = append(gaps, r.Gaps...)
		if r.Status == model.EndpointOK && r.TLS != nil {
			fp := &model.Fingerprint{ALPN: r.TLS.ALPN, Platform: httpprobe.PlatformUnknown}
			switch {
			case j.port == 443:
				h := httpprobe.Fingerprint(ctx, s.cfg.Dialer.Dial, addr, host, s.UserAgent(), s.cfg.HandshakeTimeout)
				fp.Server, fp.Platform, fp.Vendor, fp.Via = h.Server, h.Platform, h.Vendor, h.Via
				ep.Probes = append(ep.Probes, h.Probe)
			case r.Greeting != "":
				fp.Greeting = r.Greeting
				fp.Platform, fp.Vendor = httpprobe.ClassifyGreeting(r.Greeting)
				fp.Via = "mail greeting"
			}
			ep.Fingerprint = fp
		}
		if r.Status != model.EndpointOK && r.Status != model.EndpointClosed {
			gaps = append(gaps, gapText(j, label, r.StatusText))
		}
	case "ssh":
		r := sshprobe.Probe(ctx, sshprobe.Env{Dial: s.cfg.Dialer.Dial, ConnectTimeout: s.cfg.Dialer.ConnectTimeout,
			HandshakeTimeout: s.cfg.HandshakeTimeout, ClientBanner: s.SSHBanner(), FetchHostKey: s.cfg.FetchSSHHostKey}, addr)
		ep.Status, ep.SSH, ep.Probes = r.Status, r.SSH, r.Probes
		gaps = append(gaps, r.Gaps...)
		if r.SSH != nil {
			fp := &model.Fingerprint{Server: r.SSH.Banner, Platform: httpprobe.PlatformUnknown, Vendor: r.SSH.Software, Via: "SSH banner"}
			switch r.SSH.Software {
			case "OpenSSH":
				fp.Platform = httpprobe.PlatformOpenSSH
			case "Dropbear":
				fp.Platform = httpprobe.PlatformDropbear
			}
			ep.Fingerprint = fp
			if len(r.SSH.Kex) == 0 && r.Status == model.EndpointOK {
				// Banner but no algorithm list: report, but don't grade.
				ep.Status = model.EndpointError
			}
		}
		if r.Status != model.EndpointOK && r.Status != model.EndpointClosed && len(r.Gaps) == 0 {
			gaps = append(gaps, gapText(j, label, r.StatusText))
		}
	}
	if ep.Status == model.EndpointOK {
		score.Endpoint(&ep)
	}
	ep.DurationMS = time.Since(start).Milliseconds()
	return ep, gaps
}

// inheritCDN applies a CDN classification made on port 443 (from its HTTP
// headers) to the other TLS ports of the same IP, which a CDN edge serves
// with the same TLS stack, and re-scores them so they get the CDN advice.
func inheritCDN(eps []model.Endpoint) {
	cdn := map[string]*model.Fingerprint{}
	for i := range eps {
		e := &eps[i]
		if e.Port == 443 && e.Fingerprint != nil && e.Fingerprint.Platform == httpprobe.PlatformCDN {
			cdn[e.IP] = e.Fingerprint
		}
	}
	for i := range eps {
		e := &eps[i]
		fp, ok := cdn[e.IP]
		if !ok || e.Port == 443 || e.TLS == nil || e.Status != model.EndpointOK || e.Fingerprint == nil ||
			e.Fingerprint.Platform != httpprobe.PlatformUnknown {
			continue
		}
		e.Fingerprint.Platform, e.Fingerprint.Vendor = fp.Platform, fp.Vendor
		e.Fingerprint.Via = "same IP as port 443 (" + fp.Via + ")"
		e.Probes = append(e.Probes, model.Probe{ID: "T8", Name: "Server fingerprint",
			Offered: "no HTTP request on this port; classification taken from port 443 on the same IP",
			Result:  "port 443 identified as " + fp.Vendor + " (" + fp.Via + ")", OK: true})
		score.Endpoint(e)
	}
}

// recoverAs is deferred at the top of every goroutine the scanner starts: a
// panic there would otherwise take the whole server down. It logs the stack
// and lets fallback record the failure as a gap.
func recoverAs(what, where string, fallback func()) {
	if r := recover(); r != nil {
		slog.Error("scanner goroutine panicked", "in", what, "target", where, "panic", r, "stack", string(debug.Stack()))
		fallback()
	}
}

// testHook lets tests inject a panic at a named point; nil in production.
var testHookFn func(point string)

func testHook(point string) {
	if testHookFn != nil {
		testHookFn(point)
	}
}

func t2Errored(ep model.Endpoint) bool {
	for _, p := range ep.Probes {
		if p.ID == "T2" && p.Error {
			return true
		}
	}
	return false
}

func gapText(j job, label, text string) string {
	if strings.HasPrefix(text, "connect timed out") {
		return fmt.Sprintf("port %d timed out on %s", j.port, j.ip)
	}
	return fmt.Sprintf("%s (%s): %s", label, strings.ToUpper(j.proto), text)
}

func summarize(ep model.Endpoint) EndpointDone {
	d := EndpointDone{EndpointRef: EndpointRef{ep.IP, ep.Port, ep.Protocol}, Status: ep.Status, Grade: ep.Grade}
	switch {
	case ep.TLS != nil:
		pqc := ep.TLS.PQCHybrid
		if pqc || !t2Errored(ep) { // unknown stays nil
			d.PQC = &pqc
		}
		if len(ep.TLS.Versions) > 0 {
			d.Detail = "TLS " + ep.TLS.Versions[0]
		}
		if len(ep.TLS.Chain) > 0 {
			d.Detail += " · " + ep.TLS.Chain[0].KeyLabel()
		}
	case ep.SSH != nil:
		pqc := len(ep.SSH.PQCKex) > 0
		d.PQC = &pqc
		d.Detail = strings.TrimSpace(ep.SSH.Software + " " + ep.SSH.Version)
	}
	if ep.Status != model.EndpointOK {
		for _, p := range ep.Probes {
			if p.Error || !p.OK {
				d.StatusText = p.Result
				break
			}
		}
	}
	return d
}
