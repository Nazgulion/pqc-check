package netx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

// listen accepts connections and holds them open without answering.
func listen(t *testing.T) netip.AddrPort {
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
			go func() { _, _ = c.Read(make([]byte, 1)); c.Close() }()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// The slot map only holds IPs with a connection open or waiting.
func TestSlotsAreDropped(t *testing.T) {
	addr := listen(t)
	d := NewDialer(true)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ { // more than PerIP, so some wait
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := d.Dial(ctx, addr)
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(5 * time.Millisecond)
			c.Close()
		}()
	}
	// Different loopback IPs (127.0.0.0/8): each gets its own entry.
	for i := 2; i < 6; i++ {
		ip := netip.AddrFrom4([4]byte{127, 0, 0, byte(i)})
		if c, err := d.Dial(ctx, netip.AddrPortFrom(ip, addr.Port())); err == nil {
			c.Close()
		}
	}
	wg.Wait()
	if n := d.tracked(); n != 0 {
		t.Errorf("%d IPs still tracked after every connection closed", n)
	}
}

// A waiter whose context ends gives its reference back too.
func TestSlotWaiterCancelled(t *testing.T) {
	addr := listen(t)
	d := NewDialer(true)
	d.PerIP = 1
	held, err := d.Dial(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.Dial(ctx, addr); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting dial: %v", err)
	}
	held.Close()
	if n := d.tracked(); n != 0 {
		t.Errorf("%d IPs still tracked", n)
	}
}

// Cancelling the dial context stops blocked reads at once, even when the
// probe set its own long deadline (before or after the cancel).
func TestCancelExpiresConn(t *testing.T) {
	addr := listen(t)
	d := NewDialer(true)
	ctx, cancel := context.WithCancel(context.Background())
	c, err := d.Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("read returned %v after %s; want a prompt timeout", err, time.Since(start))
	}
	// A deadline set after the cancel can't revive the conn.
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read after re-arming the deadline: %v", err)
	}
}
