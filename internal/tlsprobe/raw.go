package tlsprobe

// Raw ClientHello / ServerHello engine. Probes that need cipher suites or
// versions Go's crypto/tls refuses to offer (TLS 1.0/1.1, RSA key transport,
// DHE, 3DES ...) send a hand-built ClientHello, read the server's first
// flight and close. Nothing beyond the plaintext handshake is ever read and
// no key exchange is completed.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	recordHandshake        = 22
	recordAlert            = 21
	recordChangeCipherSpec = 20
	recordApplicationData  = 23

	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsCertificateReq    = 13
	hsServerHelloDone   = 14

	extServerName        = 0
	extSupportedGroups   = 10
	extECPointFormats    = 11
	extSignatureAlgs     = 13
	extALPN              = 16
	extPadding           = 21
	extExtendedMS        = 23
	extSessionTicket     = 35
	extSupportedVersions = 43
	extPSKModes          = 45
	extKeyShare          = 51
	extRenegotiationInfo = 0xff01
)

// helloRetryRequestRandom is the special ServerHello.random of a HelloRetryRequest
// (RFC 8446 §4.1.3).
var helloRetryRequestRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// signatureSchemes offered in signature_algorithms. SHA-1 entries are kept
// so that very old TLS 1.2 servers still answer; nothing is verified anyway.
var signatureSchemes = []uint16{
	0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
	0x0807, 0x0808, 0x0603, 0x0809, 0x080a, 0x080b, 0x0201, 0x0203,
}

// helloSpec describes one raw ClientHello.
type helloSpec struct {
	MaxVersion uint16 // VersionTLS10 ... VersionTLS13
	Suites     []uint16
	Groups     []uint16
	// KeyShareX25519 sends an X25519 key share (TLS 1.3 only). Without it the
	// key_share list is empty, which forces a HelloRetryRequest naming the
	// group the server picked.
	KeyShareX25519 bool
	ALPN           []string
	ServerName     string
	// ReadFlight keeps reading after a TLS ≤1.2 ServerHello until
	// ServerHelloDone, to capture the certificate chain and key exchange group.
	ReadFlight bool
}

// helloResult is what came back.
type helloResult struct {
	Alert        int // alert description, or -1
	Closed       string
	NotTLS       bool
	Raw          []byte // first bytes, when NotTLS
	Version      uint16
	Suite        uint16
	HRR          bool
	Group        uint16 // TLS 1.3 key_share group (ServerHello) or selected_group (HRR)
	ALPN         string
	Certificates [][]byte
	KexGroup     uint16 // TLS ≤1.2 ECDHE named curve from ServerKeyExchange
	DHBits       int    // TLS ≤1.2 DHE prime size
	Extensions   []uint16
}

// gotServerHello reports whether the server answered with a ServerHello
// (including a HelloRetryRequest).
func (r *helloResult) gotServerHello() bool { return r != nil && r.Version != 0 }

// describe renders the server's answer as evidence text.
func (r *helloResult) describe() string {
	switch {
	case r == nil:
		return "no answer"
	case r.NotTLS:
		return fmt.Sprintf("non-TLS response (%q)", printable(r.Raw))
	case r.Alert >= 0 && !r.gotServerHello():
		return "Alert: " + AlertName(uint8(r.Alert))
	case r.Closed != "" && !r.gotServerHello():
		return "connection closed without a ServerHello (" + r.Closed + ")"
	case r.HRR:
		return fmt.Sprintf("HelloRetryRequest: TLS %s, selected group %s", VersionName(r.Version), GroupName(r.Group))
	}
	s := fmt.Sprintf("ServerHello: TLS %s, %s", VersionName(r.Version), SuiteName(r.Suite))
	if r.Group != 0 {
		s += ", group " + GroupName(r.Group)
	}
	if r.KexGroup != 0 {
		s += ", ECDHE group " + GroupName(r.KexGroup)
	}
	if r.DHBits != 0 {
		s += fmt.Sprintf(", DHE %d-bit", r.DHBits)
	}
	return s
}

func printable(b []byte) string {
	if len(b) > 24 {
		b = b[:24]
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return string(out)
}

// buildClientHello returns the complete TLS record carrying the ClientHello.
func buildClientHello(spec helloSpec) ([]byte, error) {
	legacy := spec.MaxVersion
	if legacy > VersionTLS12 {
		legacy = VersionTLS12
	}
	random := make([]byte, 32)
	sessionID := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	if _, err := rand.Read(sessionID); err != nil {
		return nil, err
	}

	var keyShare []byte
	if spec.MaxVersion >= VersionTLS13 && spec.KeyShareX25519 {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		keyShare = k.PublicKey().Bytes()
	}

	extensions := func(b *cryptobyte.Builder, padTo int) {
		if spec.ServerName != "" {
			addExt(b, extServerName, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0) // host_name
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(spec.ServerName)) })
				})
			})
		}
		if len(spec.Groups) > 0 {
			addExt(b, extSupportedGroups, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, g := range spec.Groups {
						b.AddUint16(g)
					}
				})
			})
			addExt(b, extECPointFormats, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
			})
		}
		if spec.MaxVersion >= VersionTLS12 {
			addExt(b, extSignatureAlgs, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, s := range signatureSchemes {
						b.AddUint16(s)
					}
				})
			})
		}
		if len(spec.ALPN) > 0 {
			addExt(b, extALPN, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, p := range spec.ALPN {
						b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(p)) })
					}
				})
			})
		}
		addExt(b, extExtendedMS, nil)
		addExt(b, extSessionTicket, nil)
		addExt(b, extRenegotiationInfo, func(b *cryptobyte.Builder) { b.AddUint8(0) })
		if spec.MaxVersion >= VersionTLS13 {
			addExt(b, extSupportedVersions, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(VersionTLS13) })
			})
			addExt(b, extPSKModes, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) }) // psk_dhe_ke
			})
			addExt(b, extKeyShare, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					if keyShare != nil {
						b.AddUint16(GroupX25519)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(keyShare) })
					}
				})
			})
		}
		if padTo > 0 {
			addExt(b, extPadding, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, padTo)) })
		}
	}

	body := func(padTo int) ([]byte, error) {
		var b cryptobyte.Builder
		b.AddUint16(legacy)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sessionID) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, s := range spec.Suites {
				b.AddUint16(s)
			}
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) }) // null compression
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { extensions(b, padTo) })
		return b.Bytes()
	}

	hello, err := body(-1)
	if err != nil {
		return nil, err
	}
	// Some load balancers hang on ClientHellos of 256–511 bytes; pad past
	// that range like browsers do (RFC 7685).
	if n := len(hello) + 4; n > 0xff && n < 0x200 {
		pad := 0x200 - n - 4
		if pad < 0 {
			pad = 0
		}
		if hello, err = body(pad); err != nil {
			return nil, err
		}
	}

	var hs cryptobyte.Builder
	hs.AddUint8(1) // client_hello
	hs.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(hello) })
	msg, err := hs.Bytes()
	if err != nil {
		return nil, err
	}
	var rec cryptobyte.Builder
	rec.AddUint8(recordHandshake)
	rec.AddUint16(VersionTLS10) // record-layer version, as most clients send
	rec.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(msg) })
	return rec.Bytes()
}

func addExt(b *cryptobyte.Builder, typ uint16, data func(*cryptobyte.Builder)) {
	b.AddUint16(typ)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		if data != nil {
			data(b)
		}
	})
}

// errTimeout marks a probe that got no answer in time.
var errTimeout = errors.New("timed out waiting for the server")

// rawHello sends spec over conn and parses the server's first flight.
// A returned error means the probe could not be completed (timeout, local
// failure); protocol-level refusals are reported in the result.
func rawHello(conn net.Conn, spec helloSpec, deadline time.Time) (*helloResult, error) {
	rec, err := buildClientHello(spec)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(deadline)
	res := &helloResult{Alert: -1}
	if _, err := conn.Write(rec); err != nil {
		if isTimeout(err) {
			return res, errTimeout // our deadline (or a cancelled scan), not the server
		}
		res.Closed = shortNetErr(err)
		return res, nil
	}
	rr := &recordReader{r: bufio.NewReaderSize(conn, 8192)}
	for {
		msgType, msg, alert, err := rr.next()
		if err != nil {
			var nt notTLSError
			switch {
			case errors.As(err, &nt):
				res.NotTLS = true
				res.Raw = nt.raw
				return res, nil
			case isTimeout(err):
				if res.gotServerHello() {
					return res, nil // got what matters; flight incomplete
				}
				return res, errTimeout
			default:
				res.Closed = shortNetErr(err)
				return res, nil
			}
		}
		if alert >= 0 {
			res.Alert = alert
			return res, nil
		}
		if msgType < 0 { // ChangeCipherSpec / encrypted data: first flight over
			return res, nil
		}
		switch msgType {
		case hsServerHello:
			if err := parseServerHello(msg, res); err != nil {
				return res, fmt.Errorf("malformed ServerHello: %w", err)
			}
			if res.HRR || res.Version >= VersionTLS13 || !spec.ReadFlight {
				return res, nil
			}
		case hsCertificate:
			if res.Version < VersionTLS13 {
				res.Certificates = parseCertificateList(msg)
			}
		case hsServerKeyExchange:
			parseServerKeyExchange(msg, res)
		case hsServerHelloDone:
			return res, nil
		case hsCertificateReq:
			// nothing to read
		default:
			if !res.gotServerHello() {
				return res, fmt.Errorf("unexpected handshake message %d before ServerHello", msgType)
			}
		}
	}
}

// maxHandshakeMsg bounds one plaintext handshake message (ServerHello,
// Certificate, ServerKeyExchange, CertificateRequest). Real certificate chains
// are a few KiB; 256 KiB leaves room for long CA lists in CertificateRequest.
const maxHandshakeMsg = 256 << 10

// recordReader turns TLS records into handshake messages.
type recordReader struct {
	r     *bufio.Reader
	hsBuf []byte
}

type notTLSError struct{ raw []byte }

func (notTLSError) Error() string { return "not a TLS response" }

// next returns the next handshake message (type, body), or an alert
// description (≥0), or msgType -1 when a non-handshake record ends the
// plaintext flight.
func (rr *recordReader) next() (msgType int, body []byte, alert int, err error) {
	for {
		if len(rr.hsBuf) >= 4 {
			n := int(rr.hsBuf[1])<<16 | int(rr.hsBuf[2])<<8 | int(rr.hsBuf[3])
			if n > maxHandshakeMsg {
				return 0, nil, -1, errors.New("handshake message too large")
			}
			if len(rr.hsBuf) >= 4+n {
				t := int(rr.hsBuf[0])
				body := rr.hsBuf[4 : 4+n]
				rr.hsBuf = rr.hsBuf[4+n:]
				return t, body, -1, nil
			}
		}
		hdr := make([]byte, 5)
		if n, err := io.ReadFull(rr.r, hdr); err != nil {
			if n > 0 && !looksLikeTLS(hdr[:n]) {
				return 0, nil, -1, notTLSError{raw: hdr[:n]}
			}
			return 0, nil, -1, err
		}
		if !looksLikeTLS(hdr) {
			extra, _ := rr.r.Peek(min(rr.r.Buffered(), 40))
			return 0, nil, -1, notTLSError{raw: append(hdr, extra...)}
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		if n > 16384+2048 {
			return 0, nil, -1, notTLSError{raw: hdr}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(rr.r, payload); err != nil {
			return 0, nil, -1, err
		}
		switch hdr[0] {
		case recordAlert:
			if len(payload) >= 2 {
				return 0, nil, int(payload[1]), nil
			}
			return 0, nil, -1, errors.New("truncated alert")
		case recordHandshake:
			rr.hsBuf = append(rr.hsBuf, payload...)
		case recordChangeCipherSpec:
			continue // TLS 1.3 middlebox-compatibility CCS
		default:
			return -1, nil, -1, nil
		}
	}
}

// looksLikeTLS checks a (possibly partial) record header.
func looksLikeTLS(hdr []byte) bool {
	if len(hdr) == 0 {
		return false
	}
	switch hdr[0] {
	case recordHandshake, recordAlert, recordChangeCipherSpec, recordApplicationData:
	default:
		return false
	}
	if len(hdr) >= 3 {
		return hdr[1] == 3 && hdr[2] <= 4
	}
	return true
}

func parseServerHello(msg []byte, res *helloResult) error {
	s := cryptobyte.String(msg)
	var random, sid []byte
	var comp uint8
	if !s.ReadUint16(&res.Version) || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed((*cryptobyte.String)(&sid)) ||
		!s.ReadUint16(&res.Suite) || !s.ReadUint8(&comp) {
		return errors.New("truncated")
	}
	res.HRR = bytes.Equal(random, helloRetryRequestRandom)
	if s.Empty() {
		return nil
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return errors.New("bad extensions")
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return errors.New("bad extension")
		}
		res.Extensions = append(res.Extensions, typ)
		switch typ {
		case extSupportedVersions:
			var v uint16
			if data.ReadUint16(&v) {
				res.Version = v
			}
		case extKeyShare:
			var g uint16
			if data.ReadUint16(&g) {
				res.Group = g
			}
		case extALPN:
			var list, proto cryptobyte.String
			if data.ReadUint16LengthPrefixed(&list) && list.ReadUint8LengthPrefixed(&proto) {
				res.ALPN = string(proto)
			}
		}
	}
	return nil
}

func parseCertificateList(msg []byte) [][]byte {
	s := cryptobyte.String(msg)
	var list cryptobyte.String
	if !s.ReadUint24LengthPrefixed(&list) {
		return nil
	}
	var out [][]byte
	for !list.Empty() {
		var der cryptobyte.String
		if !list.ReadUint24LengthPrefixed(&der) {
			break
		}
		out = append(out, append([]byte(nil), der...))
	}
	return out
}

func parseServerKeyExchange(msg []byte, res *helloResult) {
	s := cryptobyte.String(msg)
	switch {
	case isECDHESuite(res.Suite):
		var curveType uint8
		var curve uint16
		if s.ReadUint8(&curveType) && curveType == 3 && s.ReadUint16(&curve) {
			res.KexGroup = curve
		}
	case isDHESuite(res.Suite):
		var p cryptobyte.String
		if s.ReadUint16LengthPrefixed(&p) {
			b := []byte(p)
			for len(b) > 0 && b[0] == 0 {
				b = b[1:]
			}
			if len(b) > 0 {
				bits := len(b) * 8
				for top := b[0]; top&0x80 == 0; top <<= 1 {
					bits--
				}
				res.DHBits = bits
			}
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// shortNetErr condenses a network error into evidence text.
func shortNetErr(err error) string {
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "server closed the connection"
	case isTimeout(err):
		return "timed out"
	}
	msg := err.Error()
	for _, k := range []string{"connection reset by peer", "broken pipe", "connection refused", "network is unreachable", "no route to host"} {
		if bytes.Contains([]byte(msg), []byte(k)) {
			return k
		}
	}
	return msg
}
