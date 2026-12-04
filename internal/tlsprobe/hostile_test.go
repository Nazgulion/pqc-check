package tlsprobe

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// fakeRSAPub returns an RSA public key with a random modulus of the given
// size: enough to put in a certificate, nothing can sign with it.
func fakeRSAPub(bits int) *rsa.PublicKey {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits)))
	n.SetBit(n, bits-1, 1)
	n.SetBit(n, 0, 1)
	return &rsa.PublicKey{N: n, E: 1<<31 - 1}
}

// certWithKey makes a certificate for "test.example" carrying pub, signed by
// ecKey (so it parses; nothing checks that the signature chains anywhere).
func certWithKey(t *testing.T, pub any, isCA bool) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "test.example"},
		DNSNames:     []string{"test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	if isCA {
		tmpl.Subject.CommonName, tmpl.DNSNames = "Evil CA", nil
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// A TLS 1.3-only server whose certificate Go refuses (RSA key > 8192 bits).
// The server still accepted the hybrid group, so hybrid support must be
// reported, the failure must not read as "not supported", and the missing
// chain must be a gap.
func TestLocalCertFailureStillProvesHybrid(t *testing.T) {
	cert := tls.Certificate{Certificate: [][]byte{certWithKey(t, fakeRSAPub(9000), false)}, PrivateKey: ecKey}
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.Status != "ok" || r.TLS == nil {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
	if !r.TLS.PQCHybrid || r.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Errorf("pqc_hybrid=%v negotiated=%q; probes %+v", r.TLS.PQCHybrid, r.TLS.NegotiatedGroup, r.Probes)
	}
	for _, id := range []string{"T2", "T3"} {
		if p := findProbe(r, id); !p.OK || p.Error {
			t.Errorf("%s = %+v, want OK (group accepted)", id, p)
		}
	}
	if !slices.Equal(r.TLS.Versions, []string{"1.3"}) {
		t.Errorf("versions = %v", r.TLS.Versions)
	}
	if p := findProbe(r, "T7"); !p.Error {
		t.Errorf("T7 should be an error (no certificate read): %+v", p)
	}
	if !slices.ContainsFunc(r.Gaps, func(g string) bool { return strings.HasPrefix(g, "T7 ") }) {
		t.Errorf("gaps %v should mention T7", r.Gaps)
	}
}

// Same certificate, but the server has no hybrid: T2 is a clean refusal and
// T3 still reports the classical group it picked.
func TestLocalCertFailureClassicalServer(t *testing.T) {
	cert := tls.Certificate{Certificate: [][]byte{certWithKey(t, fakeRSAPub(9000), false)}, PrivateKey: ecKey}
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}})
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.TLS == nil || r.TLS.PQCHybrid || r.TLS.NegotiatedGroup != "X25519" {
		t.Fatalf("want classical X25519: %+v", r.TLS)
	}
	if p := findProbe(r, "T2"); p.OK || p.Error {
		t.Errorf("T2 should be a clean refusal: %+v", p)
	}
}

func TestIsServerRefusal(t *testing.T) {
	for msg, want := range map[string]bool{
		"remote error: tls: handshake failure": true,
		"EOF":                                  true,
		"read tcp 1.2.3.4:5->6.7.8.9:443: read: connection reset by peer":                  true,
		"tls: server selected unsupported group":                                           true,
		"tls: server selected unsupported protocol version 303":                            true,
		"tls: failed to parse certificate from server: x509: unsupported curve":            false,
		"tls: server sent certificate containing RSA key larger than 8192 bits":            false,
		"tls: invalid signature by the server certificate: crypto/rsa: verification error": false,
	} {
		if got := isServerRefusal(errors.New(msg)); got != want {
			t.Errorf("isServerRefusal(%q) = %v, want %v", msg, got, want)
		}
	}
}

// A TLS 1.2 server that sends a chain with a giant RSA "CA" key: reading and
// verifying it must stay cheap.
func TestGiantChainIsNotVerified(t *testing.T) {
	leaf := certWithKey(t, &ecKey.PublicKey, false)
	ca := certWithKey(t, fakeRSAPub(262144), true)
	addr := serve(t, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, ca}, PrivateKey: ecKey}},
		MaxVersion:   tls.VersionTLS12,
	})
	start := time.Now()
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("probe took %s", d)
	}
	if r.TLS == nil || len(r.TLS.Chain) != 2 {
		t.Fatalf("want a 2-certificate chain: %+v", r)
	}
	if r.TLS.ChainTrusted == nil || *r.TLS.ChainTrusted || !strings.Contains(r.TLS.ChainError, "262144-bit RSA key") {
		t.Errorf("chain_trusted=%v chain_error=%q", r.TLS.ChainTrusted, r.TLS.ChainError)
	}
}

func TestVerifyChainLimits(t *testing.T) {
	leaf, _ := x509.ParseCertificate(certWithKey(t, &ecKey.PublicKey, false))
	ok, why := verifyChainWithin([]*x509.Certificate{leaf}, "test.example", time.Second)
	if ok || why == "" || strings.HasPrefix(why, "not verified") {
		t.Errorf("self-signed leaf: ok=%v why=%q (want an ordinary verification error)", ok, why)
	}

	ders := make([][]byte, 40)
	for i := range ders {
		ders[i] = certWithKey(t, &ecKey.PublicKey, false)
	}
	certs, err := parseDERChain(ders)
	if err != nil || len(certs) != maxChainCerts {
		t.Errorf("parseDERChain read %d certificates (err %v), want %d", len(certs), err, maxChainCerts)
	}

	slow := verifyFunc
	t.Cleanup(func() { verifyFunc = slow })
	verifyFunc = func(*x509.Certificate, x509.VerifyOptions) error { time.Sleep(2 * time.Second); return nil }
	start := time.Now()
	ok, why = verifyChainWithin([]*x509.Certificate{leaf}, "test.example", 50*time.Millisecond)
	if ok || !strings.Contains(why, "took longer") || time.Since(start) > time.Second {
		t.Errorf("slow verify: ok=%v why=%q after %s", ok, why, time.Since(start))
	}
}

// stallProxy forwards to backend, except that it never answers a ClientHello
// whose supported_groups lists ffdhe2048 (only the raw-engine probes offer
// it): those probes time out, as they would behind a flaky middlebox.
func stallProxy(t *testing.T, backend netip.AddrPort) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if offersGroup(body, GroupFFDHE2048) {
					_, _ = io.Copy(io.Discard, c) // say nothing
					return
				}
				b, err := net.Dial("tcp", backend.String())
				if err != nil {
					return
				}
				defer b.Close()
				_, _ = b.Write(append(hdr, body...))
				go func() { _, _ = io.Copy(c, b); c.Close() }()
				_, _ = io.Copy(b, c)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// offersGroup parses a ClientHello handshake message for supported_groups.
func offersGroup(msg []byte, group uint16) bool {
	s := cryptobyte.String(msg)
	var typ uint8
	var body, sid, suites, comp, exts cryptobyte.String
	if !s.ReadUint8(&typ) || !s.ReadUint24LengthPrefixed(&body) || !body.Skip(2+32) ||
		!body.ReadUint8LengthPrefixed(&sid) || !body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed(&comp) || !body.ReadUint16LengthPrefixed(&exts) {
		return false
	}
	for !exts.Empty() {
		var et uint16
		var ed cryptobyte.String
		if !exts.ReadUint16(&et) || !exts.ReadUint16LengthPrefixed(&ed) {
			return false
		}
		var list cryptobyte.String
		if et != 10 || !ed.ReadUint16LengthPrefixed(&list) {
			continue
		}
		for !list.Empty() {
			var g uint16
			if list.ReadUint16(&g) && g == group {
				return true
			}
		}
	}
	return false
}

// When the raw TLS 1.3 probe times out, the TLS 1.3 handshakes still run and
// settle the question; the timed-out probes are gaps, not "unsupported".
func TestTimedOutVersionProbeIsNotNegative(t *testing.T) {
	backend := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ecKey)}})
	addr := stallProxy(t, backend)
	env := testEnv()
	env.HandshakeTimeout = 500 * time.Millisecond
	r := Probe(context.Background(), env, addr, "test.example")
	if r.Status != "ok" || r.TLS == nil {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
	if p := findProbe(r, "T1/1.3"); !p.Error {
		t.Errorf("T1/1.3 should be an error (timed out): %+v", p)
	}
	if !slices.Contains(r.TLS.Versions, "1.3") || !r.TLS.PQCHybrid {
		t.Errorf("versions %v pqc_hybrid %v: the Go handshakes should have proved both", r.TLS.Versions, r.TLS.PQCHybrid)
	}
	if !slices.ContainsFunc(r.Gaps, func(g string) bool { return strings.HasPrefix(g, "T1/1.3 ") }) {
		t.Errorf("gaps %v should mention T1/1.3", r.Gaps)
	}
}

// A panicking probe goroutine becomes an errored probe, not a crash.
func TestProbePanicIsContained(t *testing.T) {
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t, ecKey)}})
	env := testEnv()
	real := env.Dial
	var calls atomic.Int32
	env.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
		if calls.Add(1) > 1 { // the first call is T1/1.3, on the caller's goroutine
			panic("boom")
		}
		return real(ctx, a)
	}
	r := Probe(context.Background(), env, addr, "test.example")
	if r.TLS == nil {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
	for _, id := range []string{"T1/1.2", "T2", "T3", "T5", "T6"} {
		if p := findProbe(r, id); !p.Error {
			t.Errorf("%s should be an error after its panic: %+v", id, p)
		}
	}
	if len(r.Gaps) == 0 {
		t.Error("crashed probes should be gaps")
	}
}
