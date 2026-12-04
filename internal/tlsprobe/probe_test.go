package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/Nazgulion/pqc-check/internal/netx"
)

// selfSigned makes a certificate for "test.example" with the given key.
func selfSigned(t *testing.T, key any) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example"},
		DNSNames:     []string{"test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

var (
	rsaKey2048 *rsa.PrivateKey
	ecKey      *ecdsa.PrivateKey
)

func init() {
	var err error
	if rsaKey2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		panic(err)
	}
}

// serve starts a TLS server on 127.0.0.1 that completes handshakes.
func serve(t *testing.T, cfg *tls.Config) netip.AddrPort {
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
				tc := tls.Server(c, cfg)
				_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
				if tc.Handshake() == nil {
					buf := make([]byte, 1)
					_, _ = tc.Read(buf)
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func testEnv() Env {
	d := netx.NewDialer(true)
	return Env{Dial: d.Dial, ConnectTimeout: d.ConnectTimeout, HandshakeTimeout: 5 * time.Second}
}

func TestHybridPQCPositive(t *testing.T) {
	addr := serve(t, &tls.Config{
		Certificates: []tls.Certificate{selfSigned(t, ecKey)},
		MinVersion:   tls.VersionTLS12,
	})
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.Status != "ok" || r.TLS == nil {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
	if !r.TLS.PQCHybrid {
		t.Errorf("want pqc_hybrid=true; probes: %+v", r.Probes)
	}
	if r.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Errorf("negotiated_group = %q", r.TLS.NegotiatedGroup)
	}
	for _, g := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		if !slices.Contains(r.TLS.PQCGroups, g) {
			t.Errorf("pqc_groups %v missing %s", r.TLS.PQCGroups, g)
		}
	}
	if !slices.Equal(r.TLS.Versions, []string{"1.3", "1.2"}) {
		t.Errorf("versions = %v", r.TLS.Versions)
	}
	if r.TLS.RSAKex {
		t.Error("rsa_kex should be false")
	}
	if len(r.TLS.Chain) != 1 || r.TLS.Chain[0].KeyType != "ECDSA" || r.TLS.Chain[0].Curve != "P-256" {
		t.Errorf("chain = %+v", r.TLS.Chain)
	}
	if r.TLS.TLS12Group != "X25519" {
		t.Errorf("tls12_group = %q (suite %s)", r.TLS.TLS12Group, r.TLS.TLS12Suite)
	}
	if len(r.Gaps) != 0 {
		t.Errorf("gaps: %v", r.Gaps)
	}
}

func TestPQCNegativeAndNotPreferred(t *testing.T) {
	// Classical only.
	addr := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{selfSigned(t, rsaKey2048)},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.TLS == nil || r.TLS.PQCHybrid {
		t.Fatalf("want pqc_hybrid=false: %+v", r)
	}
	if r.TLS.NegotiatedGroup != "X25519" {
		t.Errorf("negotiated_group = %q", r.TLS.NegotiatedGroup)
	}
	if c := r.TLS.Chain[0]; c.KeyType != "RSA" || c.KeyBits != 2048 {
		t.Errorf("leaf = %+v", c)
	}
	t2 := findProbe(r, "T2")
	if t2.OK || t2.Error {
		t.Errorf("T2 should be a clean refusal: %+v", t2)
	}
}

func TestRSAKeyTransportAndOldTLS(t *testing.T) {
	addr := serve(t, &tls.Config{
		Certificates: []tls.Certificate{selfSigned(t, rsaKey2048)},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.TLS == nil {
		t.Fatalf("no TLS: %s", r.StatusText)
	}
	if !r.TLS.RSAKex || r.TLS.RSAKexSuite != "TLS_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("rsa_kex = %v (%s)", r.TLS.RSAKex, r.TLS.RSAKexSuite)
	}
	if !slices.Equal(r.TLS.Versions, []string{"1.2", "1.1", "1.0"}) {
		t.Errorf("versions = %v", r.TLS.Versions)
	}
	if r.TLS.TLS12Suite != "" {
		t.Errorf("tls12_suite should be empty (no ECDHE), got %s", r.TLS.TLS12Suite)
	}
	if len(r.TLS.Chain) != 1 || r.TLS.Chain[0].KeyBits != 2048 {
		t.Errorf("chain from plaintext Certificate message missing: %+v", r.TLS.Chain)
	}
	if findProbe(r, "T2").ID != "" {
		t.Error("T2 must not run without TLS 1.3")
	}
}

func TestClosedPortAndNotTLS(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	r := Probe(context.Background(), testEnv(), addr, "test.example")
	if r.Status != "closed" {
		t.Errorf("status = %s (%s)", r.Status, r.StatusText)
	}

	ln, _ = net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 100)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	r = Probe(context.Background(), testEnv(), netip.MustParseAddrPort(ln.Addr().String()), "test.example")
	if r.Status != "error" {
		t.Errorf("status = %s (%s)", r.Status, r.StatusText)
	}
}

func findProbe(r *Result, id string) (p struct {
	ID        string
	OK, Error bool
}) {
	for _, pr := range r.Probes {
		if pr.ID == id {
			p.ID, p.OK, p.Error = pr.ID, pr.OK, pr.Error
		}
	}
	return
}
