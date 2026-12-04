package tlsprobe

import (
	"crypto/tls"
	"fmt"
)

// TLS protocol versions on the wire.
const (
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// VersionName renders a wire version as "1.3", "1.2", ...
func VersionName(v uint16) string {
	switch v {
	case VersionTLS10:
		return "1.0"
	case VersionTLS11:
		return "1.1"
	case VersionTLS12:
		return "1.2"
	case VersionTLS13:
		return "1.3"
	case 0x0300:
		return "SSL 3.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// Named groups (IANA "TLS Supported Groups").
const (
	GroupP256               uint16 = 23
	GroupP384               uint16 = 24
	GroupP521               uint16 = 25
	GroupX25519             uint16 = 29
	GroupX448               uint16 = 30
	GroupFFDHE2048          uint16 = 256
	GroupFFDHE3072          uint16 = 257
	GroupMLKEM512           uint16 = 0x0200
	GroupMLKEM768           uint16 = 0x0201
	GroupMLKEM1024          uint16 = 0x0202
	GroupSecP256r1MLKEM768  uint16 = 0x11EB
	GroupX25519MLKEM768     uint16 = 0x11EC
	GroupSecP384r1MLKEM1024 uint16 = 0x11ED
	GroupX25519Kyber768D00  uint16 = 0x6399 // obsolete pre-standard draft
)

var groupNames = map[uint16]string{
	GroupP256:               "P-256",
	GroupP384:               "P-384",
	GroupP521:               "P-521",
	GroupX25519:             "X25519",
	GroupX448:               "X448",
	GroupFFDHE2048:          "ffdhe2048",
	GroupFFDHE3072:          "ffdhe3072",
	258:                     "ffdhe4096",
	GroupMLKEM512:           "MLKEM512",
	GroupMLKEM768:           "MLKEM768",
	GroupMLKEM1024:          "MLKEM1024",
	GroupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	GroupX25519MLKEM768:     "X25519MLKEM768",
	GroupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	GroupX25519Kyber768D00:  "X25519Kyber768Draft00",
}

// GroupName renders a named group.
func GroupName(g uint16) string {
	if n, ok := groupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", g)
}

// IsPQGroup reports whether a named group includes a standardised ML-KEM
// component (hybrid or pure).
func IsPQGroup(g uint16) bool {
	switch g {
	case GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupSecP384r1MLKEM1024,
		GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024:
		return true
	}
	return false
}

// IsPQGroupName is IsPQGroup for a rendered name.
func IsPQGroupName(name string) bool {
	for id, n := range groupNames {
		if n == name {
			return IsPQGroup(id)
		}
	}
	return false
}

// Cipher suites offered by the raw probes. Names follow IANA.
var suiteNames = map[uint16]string{
	// TLS 1.3
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	// ECDHE
	0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	// DHE
	0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
	// RSA key transport
	0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0096: "TLS_RSA_WITH_SEED_CBC_SHA",
	0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
	0xC09C: "TLS_RSA_WITH_AES_128_CCM",
	0xC09D: "TLS_RSA_WITH_AES_256_CCM",
	0xC050: "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
	0xC051: "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
	0xC07A: "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
	0xC07B: "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
}

// SuiteName renders a cipher suite.
func SuiteName(id uint16) string {
	if n, ok := suiteNames[id]; ok {
		return n
	}
	if n := tls.CipherSuiteName(id); n != "" && n[0] != '0' {
		return n
	}
	return fmt.Sprintf("0x%04X", id)
}

var (
	suitesTLS13 = []uint16{0x1301, 0x1302, 0x1303}

	suitesECDHE = []uint16{
		0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
		0xC023, 0xC027, 0xC024, 0xC028,
		0xC009, 0xC013, 0xC00A, 0xC014, 0xC012, 0xC008, 0xC011, 0xC007,
	}
	suitesDHE = []uint16{
		0x009E, 0x009F, 0xCCAA, 0x0067, 0x006B, 0x0033, 0x0039, 0x0016, 0x0045, 0x0088,
	}
	// suitesRSAKex: every common TLS_RSA_WITH_* (RSA key transport) suite.
	suitesRSAKex = []uint16{
		0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A, 0x0005, 0x0004,
		0x0041, 0x0084, 0x0096, 0x0007, 0xC09C, 0xC09D, 0xC050, 0xC051, 0xC07A, 0xC07B,
	}
)

// IsRSAKexSuite reports whether a suite uses RSA key transport.
func IsRSAKexSuite(id uint16) bool {
	for _, s := range suitesRSAKex {
		if s == id {
			return true
		}
	}
	return false
}

func isECDHESuite(id uint16) bool {
	for _, s := range suitesECDHE {
		if s == id {
			return true
		}
	}
	return false
}

func isDHESuite(id uint16) bool {
	for _, s := range suitesDHE {
		if s == id {
			return true
		}
	}
	return false
}

var alertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
	21: "decryption_failed", 22: "record_overflow", 30: "decompression_failure",
	40: "handshake_failure", 41: "no_certificate", 42: "bad_certificate",
	43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired",
	46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
	49: "access_denied", 50: "decode_error", 51: "decrypt_error",
	70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
	86: "inappropriate_fallback", 90: "user_canceled", 100: "no_renegotiation",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	116: "certificate_required", 120: "no_application_protocol",
}

// AlertName renders a TLS alert description.
func AlertName(d uint8) string {
	if n, ok := alertNames[d]; ok {
		return fmt.Sprintf("%s (%d)", n, d)
	}
	return fmt.Sprintf("alert %d", d)
}
