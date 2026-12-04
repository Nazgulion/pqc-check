package dnsprobe

import (
	"context"
	"net"
	"testing"
	"time"
)

// A DNS server that never answers: cancelling ctx ends the lookup at once,
// not after the 4-second per-query timeout (times retries and zone labels).
func TestDNSSECStopsOnCancel(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	start := time.Now()
	r := DNSSEC(ctx, "a.b.c.example", []string{pc.LocalAddr().String(), pc.LocalAddr().String()})
	if d := time.Since(start); d > time.Second {
		t.Errorf("DNSSEC took %s after a cancel at 200ms", d)
	}
	if !r.Probe.Error {
		t.Errorf("probe should be an error: %+v", r.Probe)
	}
}
