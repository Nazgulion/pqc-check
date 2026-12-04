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
	sems map[netip.Addr]*ipSlots // only IPs with a connection open or waiting
}

// ipSlots is one IP's connection semaphore. refs counts the holders and
// waiters; the entry is dropped from the map when it reaches zero, so the map
// doesn't grow with every IP ever scanned.
type ipSlots struct {
	ch   chan struct{}
	refs int
}

// NewDialer returns a Dialer with the §8 defaults.
func NewDialer(allowPrivate bool) *Dialer {
	return &Dialer{ConnectTimeout: 5 * time.Second, PerIP: 3, AllowPrivate: allowPrivate}
}

// ErrBlocked is returned when asked to dial a non-public address.
var ErrBlocked = errors.New("address is not public; connection refused by policy")

// acquire takes one of ip's connection slots, waiting while all are in use.
// The returned release must be called exactly once.
func (d *Dialer) acquire(ctx context.Context, ip netip.Addr) (release func(), err error) {
	d.mu.Lock()
	if d.sems == nil {
		d.sems = map[netip.Addr]*ipSlots{}
	}
	s := d.sems[ip]
	if s == nil {
		n := d.PerIP
		if n <= 0 {
			n = 3
		}
		s = &ipSlots{ch: make(chan struct{}, n)}
		d.sems[ip] = s
	}
	s.refs++
	d.mu.Unlock()
	unref := func() {
		d.mu.Lock()
		if s.refs--; s.refs == 0 {
			delete(d.sems, ip)
		}
		d.mu.Unlock()
	}
	select {
	case s.ch <- struct{}{}:
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
	return sync.OnceFunc(func() { <-s.ch; unref() }), nil
}

// tracked returns how many IPs have an entry in the slot map (for tests).
func (d *Dialer) tracked() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sems)
}

// Dial opens a TCP connection to addr. The returned conn holds one of the
// IP's connection slots until it is closed. When ctx ends (the scan was
// cancelled or ran out of time), every read and write on the conn fails at
// once with a timeout, whatever deadline the probe set.
func (d *Dialer) Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	ip := addr.Addr().Unmap()
	if ok, why := target.IsPublic(ip); !ok && !d.AllowPrivate {
		return nil, fmt.Errorf("%w (%s)", ErrBlocked, why)
	}
	release, err := d.acquire(ctx, ip)
	if err != nil {
		return nil, err
	}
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
	sc := &slotConn{Conn: conn, release: release}
	sc.stop = context.AfterFunc(ctx, sc.expire)
	return sc, nil
}

// slotConn releases the IP slot on Close and stops all I/O once the dial
// context ends. Expiring sets a past deadline rather than closing, so the
// probes see a timeout (an incomplete probe), not "the server closed".
type slotConn struct {
	net.Conn
	release func()
	stop    func() bool

	mu      sync.Mutex
	expired bool
}

var aLongTimeAgo = time.Unix(1, 0)

func (c *slotConn) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expired = true
	_ = c.Conn.SetDeadline(aLongTimeAgo)
}

func (c *slotConn) setDeadline(t time.Time, set func(time.Time) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		t = aLongTimeAgo
	}
	return set(t)
}

func (c *slotConn) SetDeadline(t time.Time) error { return c.setDeadline(t, c.Conn.SetDeadline) }
func (c *slotConn) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, c.Conn.SetReadDeadline)
}
func (c *slotConn) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, c.Conn.SetWriteDeadline)
}

func (c *slotConn) Close() error {
	c.stop()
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
