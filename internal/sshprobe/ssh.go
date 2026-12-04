// Package sshprobe implements the SSH probes S1–S3: read the server's
// identification line and its unencrypted KEXINIT, and optionally fetch the
// host key from the first key-exchange reply. It never authenticates and
// disconnects before any session is established.
package sshprobe

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/netx"
)

const (
	msgKexInit      = 20
	msgKexECDHInit  = 30
	msgKexECDHReply = 31
	msgIgnore       = 2
	msgDebug        = 4
	msgDisconnect   = 1

	// maxPacket bounds one unencrypted packet. RFC 4253 §6.1 only requires
	// 35,000 bytes; real KEXINITs and key exchange replies are a few KiB.
	maxPacket = 64 * 1024

	// Limits on what a server may send before its identification line
	// (RFC 4253 §4.2 allows other lines first, each at most 255 bytes).
	maxBannerLine  = 1024      // bytes per line, lenient
	maxBannerLines = 64        // lines before "SSH-"
	maxBannerBytes = 16 * 1024 // bytes before "SSH-", in total
)

// PQCKexNames are the quantum-safe SSH key exchange methods (spec §2.2),
// plus the draft ML-KEM/NIST-curve hybrids some implementations ship.
var PQCKexNames = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
}

// IsPQCKex reports whether a kex method name is quantum-safe.
func IsPQCKex(name string) bool { return slices.Contains(PQCKexNames, name) }

// Env is how the probe reaches the network.
type Env struct {
	Dial             func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	ClientBanner     string // full identification line without CRLF, e.g. "SSH-2.0-PQCInspector_1.0"
	FetchHostKey     bool   // S3
}

// Result is the outcome of probing one IP:22.
type Result struct {
	Status     string
	StatusText string
	SSH        *model.SSHInfo
	Probes     []model.Probe
	Gaps       []string
}

// Probe runs S1, S2 and (optionally) S3 against addr.
func Probe(ctx context.Context, env Env, addr netip.AddrPort) *Result {
	if env.HandshakeTimeout == 0 {
		env.HandshakeTimeout = 10 * time.Second
	}
	if env.ClientBanner == "" {
		env.ClientBanner = "SSH-2.0-PQCInspector_1.0"
	}
	res := &Result{Status: model.EndpointOK}
	start := time.Now()
	s1 := model.Probe{ID: "S1", Name: "SSH banner", Offered: "connect and send " + env.ClientBanner}
	s2 := model.Probe{ID: "S2", Name: "SSH algorithm lists", Offered: "read the server's unencrypted KEXINIT"}

	conn, err := env.Dial(ctx, addr)
	if err != nil {
		res.Status, res.StatusText = netx.ClassifyDialError(ctx, err, env.ConnectTimeout)
		s1.Result, s1.Error = res.StatusText, true
		s1.DurationMS = time.Since(start).Milliseconds()
		res.Probes = append(res.Probes, s1)
		return res
	}
	defer conn.Close()
	deadline := time.Now().Add(env.HandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	br := bufio.NewReaderSize(conn, 16*1024)

	// S1: identification exchange.
	if _, err := io.WriteString(conn, env.ClientBanner+"\r\n"); err != nil {
		return fail(res, s1, start, model.EndpointError, "write failed: "+err.Error())
	}
	banner, err := readBanner(br)
	if err != nil {
		status := model.EndpointError
		text := "no SSH banner: " + err.Error()
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			text = "no SSH banner before the timeout"
		}
		res.Gaps = append(res.Gaps, fmt.Sprintf("SSH on %s: %s", addr, text))
		return fail(res, s1, start, status, text)
	}
	info := &model.SSHInfo{Banner: banner, Kex: []string{}, HostKey: []string{}, PQCKex: []string{}}
	info.Software, info.Version = ParseSoftware(banner)
	s1.OK, s1.Result = true, banner
	s1.DurationMS = time.Since(start).Milliseconds()
	res.SSH = info
	res.Probes = append(res.Probes, s1)

	// S2: read the server's KEXINIT (servers send it right after the
	// identification exchange, without waiting for ours).
	s2start := time.Now()
	kexinit, err := readPacketOfType(br, msgKexInit)
	if err != nil {
		s2.Result, s2.Error = "could not read KEXINIT: "+describe(err), true
		s2.DurationMS = time.Since(s2start).Milliseconds()
		res.Probes = append(res.Probes, s2)
		res.Gaps = append(res.Gaps, fmt.Sprintf("SSH on %s: %s", addr, s2.Result))
		return res
	}
	lists, err := parseKexInit(kexinit)
	if err != nil {
		s2.Result, s2.Error = "malformed KEXINIT: "+err.Error(), true
		res.Probes = append(res.Probes, s2)
		res.Gaps = append(res.Gaps, fmt.Sprintf("SSH on %s: %s", addr, s2.Result))
		return res
	}
	info.Kex, info.HostKey = lists[0], lists[1]
	info.Ciphers, info.MACs = lists[2], lists[4]
	for _, k := range info.Kex {
		if IsPQCKex(k) {
			info.PQCKex = append(info.PQCKex, k)
		}
	}
	s2.OK = true
	s2.Result = fmt.Sprintf("kex: %s | host key: %s", strings.Join(info.Kex, ","), strings.Join(info.HostKey, ","))
	s2.DurationMS = time.Since(s2start).Milliseconds()
	res.Probes = append(res.Probes, s2)

	// S3 (optional): fetch the RSA host key to read its size. Only when the
	// server has an RSA host key and supports curve25519-sha256.
	if env.FetchHostKey {
		if p := fetchHostKey(conn, br, info); p != nil {
			res.Probes = append(res.Probes, *p)
		}
	}
	return res
}

func fail(res *Result, p model.Probe, start time.Time, status, text string) *Result {
	res.Status, res.StatusText = status, text
	p.Result, p.Error = text, true
	p.DurationMS = time.Since(start).Milliseconds()
	res.Probes = append(res.Probes, p)
	return res
}

func describe(err error) string {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "server closed the connection"
	}
	return err.Error()
}

// readBanner reads lines until the "SSH-" identification line (RFC 4253
// §4.2 allows other lines before it). Line length, line count and total size
// are capped, so a hostile server can't make the scanner buffer without limit.
func readBanner(br *bufio.Reader) (string, error) {
	total := 0
	for i := 0; i < maxBannerLines; i++ {
		line, err := readLine(br, maxBannerLine)
		if errors.Is(err, errLineTooLong) {
			if strings.HasPrefix(line, "SSH-") {
				return "", errors.New("identification line longer than 1 KiB")
			}
			return "", fmt.Errorf("not an SSH server (line longer than 1 KiB, starting %q)", trimLine(line))
		}
		if err != nil {
			if line != "" && !strings.HasPrefix(line, "SSH-") {
				return "", fmt.Errorf("not an SSH server (got %q)", trimLine(line))
			}
			return "", err
		}
		total += len(line)
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			if len(line) > 255 {
				line = line[:255]
			}
			return trimLine(line), nil
		}
		if total > maxBannerBytes {
			return "", errors.New("not an SSH server (more than 16 KiB before the identification line)")
		}
	}
	return "", errors.New("not an SSH server (no identification line)")
}

var errLineTooLong = errors.New("line too long")

// readLine reads up to and including '\n', but at most max bytes: beyond
// that it returns the first max bytes and errLineTooLong.
func readLine(br *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > max {
			return string(buf[:max]), errLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), err
	}
}

func trimLine(s string) string {
	s = strings.TrimSpace(s)
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c >= 0x7f {
			b[i] = '?'
		}
	}
	if len(b) > 80 {
		b = b[:80]
	}
	return string(b)
}

// ParseSoftware extracts software and version from an identification line,
// e.g. "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3" → ("OpenSSH", "9.6p1").
func ParseSoftware(banner string) (software, version string) {
	rest := banner
	if strings.HasPrefix(rest, "SSH-") {
		if parts := strings.SplitN(rest, "-", 3); len(parts) == 3 {
			rest = parts[2]
		}
	}
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	if v, ok := strings.CutPrefix(rest, "OpenSSH_for_Windows_"); ok {
		return "OpenSSH", v
	}
	if i := strings.IndexByte(rest, '_'); i > 0 {
		software, version = rest[:i], rest[i+1:]
	} else {
		software = rest
	}
	if strings.EqualFold(software, "dropbear") {
		software = "Dropbear"
	}
	return software, version
}

// OpenSSHVersion returns (major, minor, ok) for an OpenSSH version string
// such as "9.6p1".
func OpenSSHVersion(v string) (int, int, bool) {
	end := 0
	for end < len(v) && (v[end] == '.' || (v[end] >= '0' && v[end] <= '9')) {
		end++
	}
	parts := strings.Split(v[:end], ".")
	if len(parts) < 1 || parts[0] == "" {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	minor := 0
	if len(parts) > 1 && parts[1] != "" {
		minor, _ = strconv.Atoi(parts[1])
	}
	return maj, minor, true
}

// readPacket reads one unencrypted binary packet and returns its payload.
func readPacket(br *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if plen < 5 || plen > maxPacket || pad >= int(plen) {
		return nil, fmt.Errorf("bad packet length %d", plen)
	}
	rest := make([]byte, plen-1)
	if _, err := io.ReadFull(br, rest); err != nil {
		return nil, err
	}
	return rest[:len(rest)-pad], nil
}

func readPacketOfType(br *bufio.Reader, want byte) ([]byte, error) {
	for i := 0; i < 16; i++ {
		p, err := readPacket(br)
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			continue
		}
		switch p[0] {
		case want:
			return p, nil
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			return nil, errors.New("server sent DISCONNECT")
		default:
			return nil, fmt.Errorf("unexpected message %d", p[0])
		}
	}
	return nil, errors.New("too many packets before the expected message")
}

// parseKexInit returns the ten name-lists of a KEXINIT payload.
func parseKexInit(p []byte) ([10][]string, error) {
	var out [10][]string
	if len(p) < 17 || p[0] != msgKexInit {
		return out, errors.New("not a KEXINIT")
	}
	b := p[17:]
	for i := 0; i < 10; i++ {
		s, rest, ok := readString(b)
		if !ok {
			return out, fmt.Errorf("truncated name-list %d", i)
		}
		b = rest
		out[i] = []string{}
		if len(s) > 0 {
			out[i] = strings.Split(string(s), ",")
		}
	}
	return out, nil
}

func readString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func appendString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func writePacket(w io.Writer, payload []byte) error {
	const block = 8
	pad := block - (5+len(payload))%block
	if pad < 4 {
		pad += block
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, payload...)
	padding := make([]byte, pad)
	_, _ = rand.Read(padding)
	pkt = append(pkt, padding...)
	_, err := w.Write(pkt)
	return err
}

var rsaHostKeyAlgs = []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}

// fetchHostKey performs the first half of a curve25519-sha256 key exchange to
// receive the host key (S3), then stops. No shared secret is used, no
// NEWKEYS is sent, nothing is authenticated.
func fetchHostKey(conn net.Conn, br *bufio.Reader, info *model.SSHInfo) *model.Probe {
	var kex string
	for _, k := range []string{"curve25519-sha256", "curve25519-sha256@libssh.org"} {
		if slices.Contains(info.Kex, k) {
			kex = k
			break
		}
	}
	var hostAlgs []string
	for _, a := range rsaHostKeyAlgs {
		if slices.Contains(info.HostKey, a) {
			hostAlgs = append(hostAlgs, a)
		}
	}
	if kex == "" || len(hostAlgs) == 0 {
		return nil
	}
	start := time.Now()
	p := &model.Probe{ID: "S3", Name: "SSH RSA host key size",
		Offered: "KEXINIT (" + kex + ", " + strings.Join(hostAlgs, ",") + ") + ECDH init; disconnect after the reply"}
	done := func(ok bool, result string) *model.Probe {
		p.OK, p.Result = ok, result
		p.DurationMS = time.Since(start).Milliseconds()
		return p
	}

	cookie := make([]byte, 16)
	_, _ = rand.Read(cookie)
	ki := []byte{msgKexInit}
	ki = append(ki, cookie...)
	ciphers := strings.Join(info.Ciphers, ",")
	macs := strings.Join(info.MACs, ",")
	if ciphers == "" {
		ciphers = "aes128-ctr"
	}
	if macs == "" {
		macs = "hmac-sha2-256"
	}
	for _, l := range []string{kex, strings.Join(hostAlgs, ","), ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		ki = appendString(ki, []byte(l))
	}
	ki = append(ki, 0, 0, 0, 0, 0) // first_kex_packet_follows=false, reserved
	if err := writePacket(conn, ki); err != nil {
		return done(false, "write failed: "+err.Error())
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return done(false, err.Error())
	}
	init := appendString([]byte{msgKexECDHInit}, priv.PublicKey().Bytes())
	if err := writePacket(conn, init); err != nil {
		return done(false, "write failed: "+err.Error())
	}
	reply, err := readPacketOfType(br, msgKexECDHReply)
	if err != nil {
		return done(false, "no key exchange reply: "+describe(err))
	}
	blob, _, ok := readString(reply[1:])
	if !ok {
		return done(false, "malformed key exchange reply")
	}
	sum := sha256.Sum256(blob)
	info.HostKeySHA = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	typ, rest, ok := readString(blob)
	if !ok {
		return done(false, "malformed host key")
	}
	info.HostKeyType = string(typ)
	if string(typ) == "ssh-rsa" {
		_, rest, ok1 := readString(rest) // e
		n, _, ok2 := readString(rest)    // n
		if ok1 && ok2 {
			info.HostKeyBits = new(big.Int).SetBytes(n).BitLen()
		}
	}
	return done(true, fmt.Sprintf("host key %s, %d bits, %s", info.HostKeyType, info.HostKeyBits, info.HostKeySHA))
}
