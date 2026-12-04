package sshprobe

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// hostile starts a server that writes chunk repeatedly (up to total bytes),
// then holds the connection open until the client goes away.
func hostile(t *testing.T, chunk string, total int) netip.AddrPort {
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
				for sent := 0; sent < total; sent += len(chunk) {
					if _, err := c.Write([]byte(chunk)); err != nil {
						return
					}
				}
				// Drain until the client hangs up. Closing with the client's
				// banner unread would send a reset, which can discard lines
				// the client has not read yet and make the test flaky.
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// A server that streams megabytes without a newline must be rejected after
// about 1 KiB, not buffered until the handshake timeout.
func TestBannerWithoutNewlineIsBounded(t *testing.T) {
	addr := hostile(t, strings.Repeat("A", 64*1024), 256<<20)
	start := time.Now()
	r := Probe(context.Background(), env(), addr)
	if r.Status != "error" || !strings.Contains(r.StatusText, "longer than 1 KiB") {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s; the read should stop at the line cap", d)
	}
}

func TestBannerTooManyLines(t *testing.T) {
	addr := hostile(t, "hello\r\n", 7*200)
	r := Probe(context.Background(), env(), addr)
	if r.Status != "error" || !strings.Contains(r.StatusText, "no identification line") {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
}

func TestBannerTooManyBytes(t *testing.T) {
	addr := hostile(t, strings.Repeat("x", 1000)+"\r\n", 1002*40)
	r := Probe(context.Background(), env(), addr)
	if r.Status != "error" || !strings.Contains(r.StatusText, "16 KiB") {
		t.Fatalf("status %s: %s", r.Status, r.StatusText)
	}
}

func TestReadLine(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader("short\nlong-line-here\n"), 16)
	if l, err := readLine(br, 10); err != nil || l != "short\n" {
		t.Fatalf("got %q, %v", l, err)
	}
	if l, err := readLine(br, 10); err != errLineTooLong || l != "long-line-" {
		t.Fatalf("got %q, %v", l, err)
	}
}
