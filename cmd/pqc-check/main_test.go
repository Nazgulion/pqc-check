package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
)

// tlsServer starts a local TLS server with a self-signed ECDSA certificate
// and returns its port. maxVersion 0 means Go's default (TLS 1.3, which
// offers X25519MLKEM768).
func tlsServer(t *testing.T, maxVersion uint16) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MaxVersion: maxVersion}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
			}()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestHybridServerJSON(t *testing.T) {
	port := tlsServer(t, 0)
	code, out, stderr := runCLI(t, "127.0.0.1", "--tls-ports", port, "--no-ssh", "-f", "json", "-q", "--fail-under", "A")
	if code != exitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	var r model.ScanResult
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("bad JSON: %v\n%s", err, out)
	}
	if r.Grade != "A" || len(r.Endpoints) != 1 {
		t.Fatalf("grade %q, %d endpoints; want A, 1", r.Grade, len(r.Endpoints))
	}
	e := r.Endpoints[0]
	if e.TLS == nil || !e.TLS.PQCHybrid || e.TLS.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("TLS info = %+v, want hybrid X25519MLKEM768", e.TLS)
	}
	if r.DNS.DNSSECAlg != nil || slices.ContainsFunc(r.DNS.Probes, func(p model.Probe) bool { return p.ID == "D2" }) {
		t.Error("DNSSEC must be skipped for an IP target")
	}
}

func TestTLS12OnlyFailsThreshold(t *testing.T) {
	port := tlsServer(t, tls.VersionTLS12)

	code, out, _ := runCLI(t, "--no-ssh", "-q", "--no-color", "--fail-under", "C", "--tls-ports", port, "127.0.0.1")
	if code != exitBelowGrade {
		t.Fatalf("exit %d, want %d (grade D is worse than C)\n%s", code, exitBelowGrade, out)
	}
	for _, want := range []string{"Grade D", "PQC impossible: TLS 1.3 required", "Fix: Upgrade the TLS stack"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("colors must be off when stdout is not a terminal")
	}

	code, out, _ = runCLI(t, "--no-ssh", "-q", "-f", "md", "--tls-ports", port, "127.0.0.1")
	if code != exitOK {
		t.Fatalf("md: exit %d", code)
	}
	for _, want := range []string{"# PQC readiness report: 127.0.0.1", "**Grade D**", "### High: PQC impossible: TLS 1.3 required", "<details><summary>Evidence</summary>"} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown report lacks %q:\n%s", want, out)
		}
	}
}

func TestURLPortAndTargetsFile(t *testing.T) {
	port := tlsServer(t, 0)
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# my servers\nhttps://127.0.0.1:"+port+"/login   # web\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	code, _, stderr := runCLI(t, "-i", list, "--no-ssh", "-f", "json", "-o", report)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "Report written to "+report) {
		t.Errorf("stderr = %q", stderr)
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var r model.ScanResult
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Endpoints) != 1 || strconv.Itoa(r.Endpoints[0].Port) != port {
		t.Fatalf("endpoints %+v, want only port %s from the URL", r.Endpoints, port)
	}
}

func TestMultipleTargetsAndScanFailure(t *testing.T) {
	port := tlsServer(t, 0)
	code, out, _ := runCLI(t, "-q", "--no-ssh", "-f", "json", "--tls-ports", port, "127.0.0.1", "does-not-exist.invalid")
	if code != exitScanFailed {
		t.Fatalf("exit %d, want %d", code, exitScanFailed)
	}
	var rs []model.ScanResult
	if err := json.Unmarshal([]byte(out), &rs); err != nil || len(rs) != 2 {
		t.Fatalf("want a JSON array of 2 results: %v\n%s", err, out)
	}
	if rs[0].Grade != "A" || rs[1].Status != model.StatusFailed || rs[1].Error == "" {
		t.Fatalf("results: %q/%q, %q/%q", rs[0].Grade, rs[0].Status, rs[1].Status, rs[1].Error)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"--format", "xml", "example.com"},
		{"--sector", "space", "example.com"},
		{"--fail-under", "E", "example.com"},
		{"--extended", "--tls-ports", "443", "example.com"},
		{"--tls-ports", "none", "--no-ssh", "example.com"},
		{"--tls-ports", "0", "example.com"},
		{"--dns", "resolver.example", "example.com"},
		{"--timeout", "1s", "example.com"},
		{"--contact", "has space", "example.com"},
		{"--bogus", "example.com"},
		{"exa mple.com"},
	}
	for _, args := range cases {
		code, _, stderr := runCLI(t, args...)
		if code != exitUsage || !strings.HasPrefix(stderr, "pqc-check: ") {
			t.Errorf("%q: exit %d, stderr %q", args, code, stderr)
		}
	}
	if code, out, _ := runCLI(t, "--help"); code != exitOK || !strings.Contains(out, "Exit status:") {
		t.Errorf("--help: exit %d", code)
	}
	if code, out, _ := runCLI(t, "--version"); code != exitOK || !strings.HasPrefix(out, "pqc-check ") {
		t.Errorf("--version: exit %d, %q", code, out)
	}
}

func TestPermute(t *testing.T) {
	var o options
	fs := newFlagSet(&o)
	got := permute(fs, []string{"example.com", "-f", "json", "--no-ssh", "b.example", "--tls-ports=8443", "--", "-odd"})
	want := []string{"-f", "json", "--no-ssh", "--tls-ports=8443", "--", "example.com", "b.example", "-odd"}
	if !slices.Equal(got, want) {
		t.Fatalf("permute = %q, want %q", got, want)
	}
}

func TestSanitizesServerText(t *testing.T) {
	evil := "nginx\x1b]0;pwned\x07\x1b[2J"
	if got := clean(evil); strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("clean left control characters: %q", got)
	}
	if got := mdCell("<script>|x\n"); got != `&lt;script&gt;\|x ` {
		t.Fatalf("mdCell = %q", got)
	}
	var b bytes.Buffer
	r := &model.ScanResult{Target: "example.com", Grade: "A", Status: model.StatusComplete, Summary: &model.Summary{Endpoints: 1},
		Endpoints: []model.Endpoint{{IP: "192.0.2.1", Port: 443, Protocol: "tls", Status: "ok", Grade: "A",
			TLS: &model.TLSInfo{Versions: []string{"1.3"}}, Fingerprint: &model.Fingerprint{Server: evil}}}}
	writeText(&b, r, palette{on: false}, true)
	writeMarkdown(&b, []*model.ScanResult{r}, true)
	if strings.ContainsAny(b.String(), "\x1b\x07") {
		t.Fatal("report contains raw control characters from server data")
	}
}
