package sshprobe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nazgulion/pqc-check/internal/netx"
)

func mpint(b []byte) []byte {
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return appendString(nil, b)
}

// fakeSSH speaks just enough SSH: banner, KEXINIT, and an ECDH reply with an
// RSA host key.
func fakeSSH(t *testing.T, banner string, kex, hostkey []string, rsaKey *rsa.PrivateKey) netip.AddrPort {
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				c.Write([]byte("a pre-banner line\r\n" + banner + "\r\n"))
				if _, err := br.ReadString('\n'); err != nil {
					return
				}
				ki := append([]byte{msgKexInit}, make([]byte, 16)...)
				for _, l := range []string{strings.Join(kex, ","), strings.Join(hostkey, ","),
					"aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
					ki = appendString(ki, []byte(l))
				}
				ki = append(ki, 0, 0, 0, 0, 0)
				writePacket(c, append([]byte{msgIgnore}, appendString(nil, []byte("x"))...))
				writePacket(c, ki)
				if _, err := readPacketOfType(br, msgKexInit); err != nil {
					return
				}
				if _, err := readPacketOfType(br, msgKexECDHInit); err != nil {
					return
				}
				blob := appendString(nil, []byte("ssh-rsa"))
				e := make([]byte, 4)
				binary.BigEndian.PutUint32(e, uint32(rsaKey.E))
				blob = append(blob, mpint(e)...)
				blob = append(blob, mpint(rsaKey.N.Bytes())...)
				reply := appendString([]byte{msgKexECDHReply}, blob)
				reply = appendString(reply, make([]byte, 32))
				reply = appendString(reply, []byte("sig"))
				writePacket(c, reply)
				br.ReadByte() // wait for close
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func env() Env {
	d := netx.NewDialer(true)
	return Env{Dial: d.Dial, ConnectTimeout: d.ConnectTimeout, HandshakeTimeout: 5 * time.Second, FetchHostKey: true}
}

func TestSSHPositive(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 3072)
	addr := fakeSSH(t, "SSH-2.0-OpenSSH_10.0p2 Debian-5",
		[]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"},
		[]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"}, key)
	r := Probe(context.Background(), env(), addr)
	if r.Status != "ok" || r.SSH == nil {
		t.Fatalf("status %s %s", r.Status, r.StatusText)
	}
	s := r.SSH
	if s.Software != "OpenSSH" || s.Version != "10.0p2" {
		t.Errorf("software %q version %q", s.Software, s.Version)
	}
	if !slices.Equal(s.PQCKex, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"}) {
		t.Errorf("pqc_kex = %v", s.PQCKex)
	}
	if s.HostKeyType != "ssh-rsa" || s.HostKeyBits != 3072 || !strings.HasPrefix(s.HostKeySHA, "SHA256:") {
		t.Errorf("host key = %s %d %s; probes %+v", s.HostKeyType, s.HostKeyBits, s.HostKeySHA, r.Probes)
	}
}

func TestSSHNegative(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr := fakeSSH(t, "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",
		[]string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"},
		[]string{"ssh-ed25519"}, key)
	r := Probe(context.Background(), env(), addr)
	if r.SSH == nil || len(r.SSH.PQCKex) != 0 {
		t.Fatalf("want no PQC kex: %+v", r)
	}
	if r.SSH.HostKeyBits != 0 {
		t.Error("S3 must not run without an RSA host key")
	}
}

func TestParseSoftware(t *testing.T) {
	cases := map[string][2]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5": {"OpenSSH", "9.6p1"},
		"SSH-2.0-OpenSSH_for_Windows_9.5":          {"OpenSSH", "9.5"},
		"SSH-2.0-dropbear_2022.83":                 {"Dropbear", "2022.83"},
		"SSH-2.0-Go":                               {"Go", ""},
		"SSH-1.99-Cisco-1.25":                      {"Cisco-1.25", ""},
	}
	for in, want := range cases {
		s, v := ParseSoftware(in)
		if s != want[0] || v != want[1] {
			t.Errorf("%s → %q %q, want %v", in, s, v, want)
		}
	}
	if maj, min, ok := OpenSSHVersion("9.6p1"); !ok || maj != 9 || min != 6 {
		t.Errorf("OpenSSHVersion = %d.%d %v", maj, min, ok)
	}
}
