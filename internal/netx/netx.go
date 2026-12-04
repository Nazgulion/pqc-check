// Package netx provides the scanner's only way onto the network: a dialer
// that connects to a pinned IP address (never a name), re-checks the address
// policy at connect time, and enforces the per-IP politeness limit (§8).
package netx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/target"
)

// Dialer connects to pinned addresses with a per-IP concurrency cap.
type Dialer struct {
	ConnectTimeout time.Duration // §8: 5 s
	PerIP          int           // §8: at most 3 concurrent connections per IP
	AllowPrivate   bool          // local testing only

	mu   sync.Mutex
	sems map[netip.Addr]chan struct{}
}

// NewDialer returns a Dialer with the §8 defaults.
func NewDialer(allowPrivate bool) *Dialer {
	return &Dialer{ConnectTimeout: 5 * time.Second, PerIP: 3, AllowPrivate: allowPrivate}
}

// ErrBlocked is returned when asked to dial a non-public address.
var ErrBlocked = errors.New("address is not public; connection refused by policy")

func (d *Dialer) sem(ip netip.Addr) chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sems == nil {
		d.sems = map[netip.Addr]chan struct{}{}
	}
	s, ok := d.sems[ip]
	if !ok {
		n := d.PerIP
		if n <= 0 {
			n = 3
		}
		s = make(chan struct{}, n)
		d.sems[ip] = s
	}
	return s
}

// Dial opens a TCP connection to addr. The returned conn holds one of the
// IP's connection slots until it is closed.
func (d *Dialer) Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	ip := addr.Addr().Unmap()
	if ok, why := target.IsPublic(ip); !ok && !d.AllowPrivate {
		return nil, fmt.Errorf("%w (%s)", ErrBlocked, why)
	}
	s := d.sem(ip)
	select {
	case s <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := sync.OnceFunc(func() { <-s })
	nd := net.Dialer{Timeout: d.ConnectTimeout}
	// Belt and braces: verify the address the kernel is about to connect to.
	nd.Control = func(network, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if ok, why := target.IsPublic(ap.Addr().Unmap()); !ok && !d.AllowPrivate {
			return fmt.Errorf("%w (%s)", ErrBlocked, why)
		}
		return nil
	}
	conn, err := nd.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, addr.Port()).String())
	if err != nil {
		release()
		return nil, err
	}
	return &slotConn{Conn: conn, release: release}, nil
}

type slotConn struct {
	net.Conn
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// ClassifyDialError maps a connect error to an endpoint status and text.
// ctx is the scan context: when it has expired the failure is the scan's
// time budget, not the target. (A connect timeout also satisfies
// errors.Is(err, context.DeadlineExceeded), so the error alone can't tell.)
func ClassifyDialError(ctx context.Context, err error, timeout time.Duration) (status, text string) {
	var ne net.Error
	switch {
	case errors.Is(err, ErrBlocked):
		return model.EndpointError, err.Error()
	case errors.Is(err, syscall.ECONNREFUSED):
		return model.EndpointClosed, "connection refused (port closed)"
	case ctx.Err() != nil:
		return model.EndpointError, "scan time budget exhausted before connecting"
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return model.EndpointFiltered, fmt.Sprintf("connect timed out after %s (filtered or offline)", timeout)
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return model.EndpointError, "no network route from the scanner to this address"
	}
	return model.EndpointError, err.Error()
}

// Routable reports whether this host has a usable route to ip. It "connects"
// a UDP socket, which only consults the routing table (no packet is sent),
// and checks that the kernel chose a global source address. A host without
// IPv6 connectivity picks a link-local source or fails outright.
func Routable(ip netip.Addr) bool {
	network := "udp4"
	if ip.Is6() && !ip.Is4In6() {
		network = "udp6"
	}
	c, err := net.Dial(network, netip.AddrPortFrom(ip, 443).String())
	if err != nil {
		return false
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return false
	}
	local, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return false
	}
	local = local.Unmap()
	return !local.IsLinkLocalUnicast() && !local.IsUnspecified() && (local.IsGlobalUnicast() || local.IsLoopback() || local.IsPrivate())
}
