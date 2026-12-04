package scan

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/netx"
	"github.com/Nazgulion/pqc-check/internal/target"
)

// silent accepts TCP connections and never says anything.
func silent(t *testing.T) uint16 {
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
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()).Port()
}

func loopbackRequest() Request {
	return Request{ScanID: "t", Target: "test.example",
		Resolution: &target.Resolution{Host: "test.example", Allowed: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}
}

func quietLogs(t *testing.T) {
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
}

// A panic in an endpoint or DNSSEC goroutine becomes a gap; Run returns.
func TestPanicInScanGoroutineIsContained(t *testing.T) {
	quietLogs(t)
	t.Cleanup(func() { testHookFn = nil })
	testHookFn = func(point string) { panic("boom at " + point) }
	port := silent(t)
	s := New(Config{Dialer: netx.NewDialer(true), TLSPortsOverride: []uint16{port}, SSHPortOverride: port,
		HandshakeTimeout: time.Second})
	res := s.Run(context.Background(), loopbackRequest(), nil)
	if len(res.Endpoints) != 2 {
		t.Fatalf("endpoints = %+v", res.Endpoints)
	}
	for _, ep := range res.Endpoints {
		if ep.Status != model.EndpointError {
			t.Errorf("%s status %s, want error", ep.Key(), ep.Status)
		}
	}
	joined := strings.Join(res.Gaps, "\n")
	if !strings.Contains(joined, "failed internally") || !strings.Contains(joined, "DNSSEC") {
		t.Errorf("gaps = %v", res.Gaps)
	}
	if res.Status != model.StatusFailed {
		t.Errorf("status = %s", res.Status)
	}
}

// Cancelling the scan (server shutdown) stops every probe promptly, even
// against a server that accepts and then says nothing, with a long
// handshake timeout.
func TestRunStopsPromptlyOnCancel(t *testing.T) {
	port := silent(t)
	s := New(Config{Dialer: netx.NewDialer(true), TLSPortsOverride: []uint16{port}, SSHPortOverride: port,
		HandshakeTimeout: 30 * time.Second, ScanTimeout: time.Minute, SkipDNSSEC: true})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	start := time.Now()
	s.Run(ctx, loopbackRequest(), nil)
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("Run took %s after a cancel at 300ms", d)
	}
}
