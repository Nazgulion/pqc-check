// Package tlsprobe implements the TLS probes T1–T7 of the build spec.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/netx"
)

// Env is how probes reach the network.
type Env struct {
	// Dial connects to exactly the given pinned address.
	Dial             func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	ConnectTimeout   time.Duration // used for evidence text only
	HandshakeTimeout time.Duration // §8: 10 s
}

// Result is the outcome of probing one IP × port for TLS.
type Result struct {
	Status     string // model.Endpoint* status
	StatusText string
	TLS        *model.TLSInfo
	Probes     []model.Probe
	Greeting   string // first line sent by a mail server after the handshake
	Gaps       []string
}

// Mail ports that send a greeting after the TLS handshake.
func isMailPort(p uint16) bool { return p == 465 || p == 993 || p == 995 }

func isHTTPSPort(p uint16) bool { return p == 443 || p == 8443 }

// T3 offers what current browsers offer: the hybrid first, then classical
// fallbacks. (Go sends key shares for X25519MLKEM768 and X25519; the server
// picks, or asks for another group with a HelloRetryRequest.)
var t3Curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// t4Groups are the "other hybrids" checked by T4 (Go ≥ 1.26 implements them).
var t4Groups = []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

var classicalGroups = []uint16{GroupX25519, GroupP256, GroupP384, GroupP521, GroupFFDHE2048, GroupFFDHE3072}

// Probe runs every TLS probe against addr, using host for SNI (omitted when
// host is an IP address).
func Probe(ctx context.Context, env Env, addr netip.AddrPort, host string) *Result {
	if env.HandshakeTimeout == 0 {
		env.HandshakeTimeout = 10 * time.Second
	}
	res := &Result{Status: model.EndpointOK}
	// RFC 6066 §3: SNI carries host names only, never IP literals.
	sni := host
	if _, err := netip.ParseAddr(host); err == nil {
		sni = ""
	}
	var alpn []string
	if isHTTPSPort(addr.Port()) {
		alpn = []string{"h2", "http/1.1"}
	}
	label := addr.String()

	// --- T1/1.3 first: it doubles as the reachability check. ---
	t13 := rawProbe(ctx, env, addr, "T1/1.3", "Supports TLS 1.3?", helloSpec{
		MaxVersion: VersionTLS13, Suites: suitesTLS13, ServerName: sni, ALPN: alpn, KeyShareX25519: true,
		Groups: append(slices.Clone(classicalGroups[:4]), GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupSecP384r1MLKEM1024, GroupFFDHE2048),
	}, "TLS 1.3 only; X25519 key share; groups X25519, P-256, P-384, P-521, hybrids, ffdhe2048")
	if t13.dialErr != nil {
		res.Status, res.StatusText = netx.ClassifyDialError(ctx, t13.dialErr, env.ConnectTimeout)
		res.Probes = append(res.Probes, t13.probe)
		return res
	}
	if t13.res != nil && t13.res.NotTLS {
		res.Status = model.EndpointError
		res.StatusText = "the service on this port did not answer as TLS (" + t13.res.describe() + ")"
		res.Probes = append(res.Probes, t13.probe)
		return res
	}
	has13 := t13.res.gotServerHello() && t13.res.Version == VersionTLS13
	// When T1/1.3 got no usable answer (timeout, malformed reply), the TLS 1.3
	// probes still run: their own answers settle whether TLS 1.3 works.
	run13 := has13 || t13.probe.Error

	// --- Everything else in parallel (the dialer caps per-IP concurrency). ---
	// A panic in one probe becomes an errored probe (a gap), never a crash.
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		raws    = map[string]*rawOutcome{"T1/1.3": t13}
		goRes   = map[string]*goOutcome{}
		launchR = func(id, name string, spec helloSpec, offered string) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var o *rawOutcome
				defer func() {
					if r := recover(); r != nil {
						o = &rawOutcome{probe: crashedProbe(id, name, offered, label, r)}
					}
					mu.Lock()
					raws[id] = o
					mu.Unlock()
				}()
				o = rawProbe(ctx, env, addr, id, name, spec, offered)
			}()
		}
		launchG = func(id, name string, curves []tls.CurveID, greet bool) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var o *goOutcome
				defer func() {
					if r := recover(); r != nil {
						o = &goOutcome{probe: crashedProbe(id, name, "TLS 1.3 handshake", label, r)}
					}
					mu.Lock()
					goRes[id] = o
					mu.Unlock()
				}()
				o = goProbe(ctx, env, addr, host, id, name, curves, alpn, greet)
			}()
		}
	)
	legacyAll := slices.Concat(suitesECDHE, suitesDHE, suitesRSAKex)
	for _, v := range []uint16{VersionTLS12, VersionTLS11, VersionTLS10} {
		launchR("T1/"+VersionName(v), "Supports TLS "+VersionName(v)+"?", helloSpec{
			MaxVersion: v, Suites: legacyAll, Groups: classicalGroups, ServerName: sni, ALPN: alpn,
		}, fmt.Sprintf("max TLS %s; %d ECDHE/DHE/RSA suites", VersionName(v), len(legacyAll)))
	}
	launchR("T5", "Accepts RSA key transport?", helloSpec{
		MaxVersion: VersionTLS12, Suites: suitesRSAKex, ServerName: sni, ALPN: alpn, ReadFlight: true,
	}, fmt.Sprintf("max TLS 1.2; only TLS_RSA_WITH_* suites (%d)", len(suitesRSAKex)))
	launchR("T6", "Classical key exchange (TLS 1.2)", helloSpec{
		MaxVersion: VersionTLS12, Suites: slices.Concat(suitesECDHE, suitesDHE), Groups: classicalGroups,
		ServerName: sni, ALPN: alpn, ReadFlight: true,
	}, "max TLS 1.2; only ECDHE/DHE suites")
	if run13 {
		launchG("T3", "Group the server prefers", t3Curves, isMailPort(addr.Port()))
		launchG("T2", "Supports X25519MLKEM768?", []tls.CurveID{tls.X25519MLKEM768}, false)
		for _, g := range t4Groups {
			launchG("T4/"+GroupName(uint16(g)), "Supports "+GroupName(uint16(g))+"?", []tls.CurveID{g}, false)
		}
	}
	wg.Wait()

	// --- Assemble. ---
	info := &model.TLSInfo{PQCGroups: []string{}, Chain: []model.Cert{}}
	res.TLS = info
	order := []string{"T1/1.3", "T1/1.2", "T1/1.1", "T1/1.0", "T2", "T3",
		"T4/" + GroupName(uint16(t4Groups[0])), "T4/" + GroupName(uint16(t4Groups[1])), "T5", "T6"}
	for _, id := range order {
		if o, ok := raws[id]; ok {
			res.Probes = append(res.Probes, o.probe)
			if o.probe.Error {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s (%s) on %s: %s", id, o.probe.Name, label, o.probe.Result))
			}
		}
		if o, ok := goRes[id]; ok {
			res.Probes = append(res.Probes, o.probe)
			if o.probe.Error {
				res.Gaps = append(res.Gaps, fmt.Sprintf("%s (%s) on %s: %s", id, o.probe.Name, label, o.probe.Result))
			}
		}
	}

	// T1: versions. A completed TLS 1.3 handshake (T2–T4) also proves 1.3,
	// and the TLS ≤1.2 answers to T5/T6 prove the version they chose, so a
	// timed-out T1 probe doesn't hide a version another probe saw.
	seen := map[uint16]bool{}
	if has13 {
		seen[VersionTLS13] = true
	}
	for _, o := range goRes {
		if o != nil && o.group != 0 {
			seen[VersionTLS13] = true
		}
	}
	for _, v := range []uint16{VersionTLS12, VersionTLS11, VersionTLS10} {
		if o := raws["T1/"+VersionName(v)]; o != nil && o.res.gotServerHello() && o.res.Version == v && !o.res.HRR {
			seen[v] = true
		}
	}
	for _, id := range []string{"T5", "T6"} {
		if o := raws[id]; o != nil && o.res.gotServerHello() && !o.res.HRR && o.res.Version <= VersionTLS12 {
			seen[o.res.Version] = true
		}
	}
	info.Versions = []string{}
	for _, v := range []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10} {
		if seen[v] {
			info.Versions = append(info.Versions, VersionName(v))
		}
	}

	// T2 / T4: hybrid support. A server that accepted the offered group
	// supports it, even if the handshake then failed on our side.
	addPQ := func(g uint16) {
		if g == GroupX25519MLKEM768 {
			info.PQCHybrid = true
		}
		if !slices.Contains(info.PQCGroups, GroupName(g)) {
			info.PQCGroups = append(info.PQCGroups, GroupName(g))
		}
	}
	if o := goRes["T2"]; o != nil && o.group == tls.X25519MLKEM768 {
		addPQ(GroupX25519MLKEM768)
	}
	for _, g := range t4Groups {
		if o := goRes["T4/"+GroupName(uint16(g))]; o != nil && o.group == g {
			addPQ(uint16(g))
		}
	}

	// T3: preferred group, TLS 1.3 suite, ALPN. When the browser-like
	// handshake lands on a hybrid, that alone proves support.
	var chainState *tls.ConnectionState
	if o := goRes["T3"]; o != nil && o.group != 0 {
		info.NegotiatedGroup = GroupName(uint16(o.group))
		if o.state.CipherSuite != 0 {
			info.TLS13Suite = tls.CipherSuiteName(o.state.CipherSuite)
		}
		if IsPQGroup(uint16(o.group)) {
			addPQ(uint16(o.group))
		}
	}
	if o := goRes["T3"]; o != nil && o.ok {
		info.ALPN = o.state.NegotiatedProtocol
		res.Greeting = o.greeting
		chainState = &o.state
	}
	// T1/1.3 sends only an X25519 key share; a HelloRetryRequest that asks
	// for X25519MLKEM768 instead means the server supports and prefers it.
	if t13.res != nil && t13.res.HRR && IsPQGroup(t13.res.Group) {
		addPQ(t13.res.Group)
	}
	if chainState == nil {
		for _, id := range []string{"T2", "T4/" + GroupName(uint16(t4Groups[0])), "T4/" + GroupName(uint16(t4Groups[1]))} {
			if o := goRes[id]; o != nil && o.ok {
				chainState = &o.state
				break
			}
		}
	}

	// T5: RSA key transport.
	if o := raws["T5"]; o != nil && o.res.gotServerHello() && IsRSAKexSuite(o.res.Suite) {
		info.RSAKex = true
		info.RSAKexSuite = SuiteName(o.res.Suite)
	}

	// T6: classical (EC)DHE in TLS ≤1.2.
	if o := raws["T6"]; o != nil && o.res.gotServerHello() && o.res.Version <= VersionTLS12 {
		info.TLS12Suite = SuiteName(o.res.Suite)
		switch {
		case o.res.KexGroup != 0:
			info.TLS12Group = GroupName(o.res.KexGroup)
		case o.res.DHBits != 0:
			info.TLS12Group = fmt.Sprintf("DHE-%d", o.res.DHBits)
		}
	}
	if info.ALPN == "" {
		for _, id := range []string{"T6", "T1/1.2", "T1/1.3"} {
			if o := raws[id]; o != nil && o.res != nil && o.res.ALPN != "" {
				info.ALPN = o.res.ALPN
				break
			}
		}
	}

	// T7: certificate chain, from TLS 1.3 if possible, else the plaintext
	// TLS ≤1.2 Certificate message.
	var certs []*x509.Certificate
	source := ""
	if chainState != nil {
		certs, source = chainState.PeerCertificates, "TLS 1.3 handshake"
	} else {
		for _, id := range []string{"T6", "T5"} {
			if o := raws[id]; o != nil && o.res != nil && len(o.res.Certificates) > 0 {
				parsed, err := parseDERChain(o.res.Certificates)
				if err != nil {
					info.ChainError = "certificate parse error: " + err.Error()
				}
				certs, source = parsed, id+" (TLS "+VersionName(o.res.Version)+" Certificate message)"
				break
			}
		}
	}
	t7 := model.Probe{ID: "T7", Name: "Certificate chain", Offered: "read from an earlier handshake"}
	if len(certs) > maxChainCerts {
		certs = certs[:maxChainCerts]
		if info.ChainError == "" {
			info.ChainError = fmt.Sprintf("the server sent more than %d certificates; only the first %d were read", maxChainCerts, maxChainCerts)
		}
	}
	if len(certs) > 0 {
		info.Chain = describeChain(certs)
		trusted, why := verifyChain(certs, host)
		info.ChainTrusted = &trusted
		if why != "" && info.ChainError == "" {
			info.ChainError = why
		}
		t7.OK = true
		t7.Result = fmt.Sprintf("%d certificate(s) from %s; leaf key %s, signed with %s", len(certs), source,
			info.Chain[0].KeyLabel(), info.Chain[0].SigAlg)
	} else {
		t7.Result = "no certificate obtained"
		if len(info.Versions) > 0 {
			// The server talks TLS, so a certificate exists: we failed to read it.
			t7.Error = true
			res.Gaps = append(res.Gaps, fmt.Sprintf("T7 (%s) on %s: %s", t7.Name, label, t7.Result))
		}
	}
	res.Probes = append(res.Probes, t7)

	if len(info.Versions) == 0 {
		res.Status = model.EndpointError
		res.StatusText = "no TLS version could be negotiated (" + t13.res.describe() + ")"
		res.TLS = nil
	}
	return res
}

// ---------------------------------------------------------------------------

type rawOutcome struct {
	probe   model.Probe
	res     *helloResult
	dialErr error
}

func rawProbe(ctx context.Context, env Env, addr netip.AddrPort, id, name string, spec helloSpec, offered string) *rawOutcome {
	start := time.Now()
	o := &rawOutcome{probe: model.Probe{ID: id, Name: name, Offered: offered}}
	defer func() { o.probe.DurationMS = time.Since(start).Milliseconds() }()
	conn, err := env.Dial(ctx, addr)
	if err != nil {
		o.dialErr = err
		_, text := netx.ClassifyDialError(ctx, err, env.ConnectTimeout)
		o.probe.Result = text
		o.probe.Error = true
		return o
	}
	defer conn.Close()
	deadline := time.Now().Add(env.HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	res, err := rawHello(conn, spec, deadline)
	o.res = res
	if err != nil {
		o.probe.Error = true
		o.probe.Result = err.Error()
		if errors.Is(err, errTimeout) {
			o.probe.Result = "no answer before the handshake timeout"
		}
		return o
	}
	o.probe.Result = res.describe()
	o.probe.OK = res.gotServerHello()
	// A version probe is only "OK" if the server agreed to that version.
	if strings.HasPrefix(id, "T1/") && o.probe.OK && spec.MaxVersion != res.Version && !res.HRR {
		o.probe.OK = false
		o.probe.Result += " (server chose a different version)"
	}
	return o
}

type goOutcome struct {
	probe    model.Probe
	ok       bool                // handshake completed
	group    tls.CurveID         // group the server accepted (also set when the handshake failed later)
	state    tls.ConnectionState // valid when ok; partial otherwise
	greeting string
}

func goProbe(ctx context.Context, env Env, addr netip.AddrPort, host, id, name string, curves []tls.CurveID, alpn []string, greet bool) *goOutcome {
	start := time.Now()
	names := make([]string, len(curves))
	for i, c := range curves {
		names[i] = GroupName(uint16(c))
	}
	o := &goOutcome{probe: model.Probe{ID: id, Name: name, Offered: "TLS 1.3 handshake offering only [" + strings.Join(names, ", ") + "]"}}
	defer func() { o.probe.DurationMS = time.Since(start).Milliseconds() }()
	conn, err := env.Dial(ctx, addr)
	if err != nil {
		_, text := netx.ClassifyDialError(ctx, err, env.ConnectTimeout)
		o.probe.Result, o.probe.Error = text, true
		return o
	}
	defer conn.Close()
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we inspect, we don't trust; the chain is verified separately
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		NextProtos:         alpn,
	}
	tc := tls.Client(conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, env.HandshakeTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		o.state = tc.ConnectionState()
		o.probe.Result = describeGoError(err)
		switch {
		case isTimeout(err) || errors.Is(err, context.DeadlineExceeded):
			o.probe.Error = true
			if len(curves) == 1 && IsPQGroup(uint16(curves[0])) {
				o.probe.Result += " — the server (or a middlebox) may be dropping the larger post-quantum ClientHello"
			}
		case o.state.CurveID != 0:
			// crypto/tls records the group only after a valid ServerHello key
			// share, so the server did accept it; what failed came later
			// (often a certificate Go can't use: brainpool, RSA > 8192 bits).
			o.group = o.state.CurveID
			o.probe.OK = true
			o.probe.Result = fmt.Sprintf("server accepted group %s (TLS %s, %s); the scanner then could not finish the handshake: %s",
				GroupName(uint16(o.group)), VersionName(o.state.Version), tls.CipherSuiteName(o.state.CipherSuite), err.Error())
		case !isServerRefusal(err):
			// A local failure says nothing about what the server supports.
			o.probe.Error = true
			o.probe.Result = "the scanner could not complete the handshake: " + err.Error()
		}
		return o
	}
	o.ok = true
	o.state = tc.ConnectionState()
	o.group = o.state.CurveID
	o.probe.OK = true
	o.probe.Result = fmt.Sprintf("handshake OK: TLS %s, group %s, %s", VersionName(o.state.Version),
		GroupName(uint16(o.state.CurveID)), tls.CipherSuiteName(o.state.CipherSuite))
	if o.state.NegotiatedProtocol != "" {
		o.probe.Result += ", ALPN " + o.state.NegotiatedProtocol
	}
	if greet {
		_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 512)
		n, _ := tc.Read(buf)
		line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
		if len(line) > 160 {
			line = line[:160]
		}
		o.greeting = printableLine(line)
	}
	_ = tc.Close()
	return o
}

func printableLine(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c >= 0x7f {
			b[i] = '?'
		}
	}
	return string(b)
}

// isServerRefusal reports whether a failed crypto/tls handshake is the
// server's answer (an alert, a closed connection, or a choice outside what we
// offered) rather than a failure on the scanner's side.
func isServerRefusal(err error) bool {
	msg := err.Error()
	for _, k := range []string{
		"remote error: tls: ",
		"EOF",
		"connection reset by peer",
		"broken pipe",
		"tls: server selected unsupported group",
		"tls: server selected unsupported protocol version",
		"tls: server selected an invalid version after a HelloRetryRequest",
		"tls: server chose an unconfigured cipher suite",
	} {
		if strings.Contains(msg, k) {
			return true
		}
	}
	return false
}

// crashedProbe records a probe that panicked, and logs the stack.
func crashedProbe(id, name, offered, label string, r any) model.Probe {
	slog.Error("TLS probe panicked", "probe", id, "endpoint", label, "panic", r, "stack", string(debug.Stack()))
	return model.Probe{ID: id, Name: name, Offered: offered, Error: true,
		Result: "the scanner failed internally while running this probe"}
}

// describeGoError turns a crypto/tls client error into evidence text.
func describeGoError(err error) string {
	msg := err.Error()
	if i := strings.Index(msg, "remote error: tls: "); i >= 0 {
		return "server refused: alert " + msg[i+len("remote error: tls: "):]
	}
	switch {
	case isTimeout(err) || errors.Is(err, context.DeadlineExceeded):
		return "no answer before the handshake timeout"
	case strings.Contains(msg, "EOF"):
		return "server closed the connection during the handshake"
	case strings.Contains(msg, "connection reset"):
		return "server reset the connection during the handshake"
	}
	return msg
}
