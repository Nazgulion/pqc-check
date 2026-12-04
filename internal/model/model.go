// Package model holds the scan result types shared by the scanner, the
// scoring engine, the store and the API. JSON field names follow §5 of the
// build spec; fields not in the spec are additive.
package model

import (
	"strconv"
	"strings"
	"time"
)

// Scan status values.
const (
	StatusQueued   = "queued"
	StatusRunning  = "running"
	StatusComplete = "complete"
	StatusDegraded = "degraded" // finished, but some probes could not run (see Gaps)
	StatusFailed   = "failed"
)

// Severities, worst first.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
	SevPass     = "pass"
)

// SeverityRank orders severities; higher is worse.
func SeverityRank(s string) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

// Fix kinds, used by the dashboard counters ("need config change" vs
// "need upgrade").
const (
	FixNone    = "none"
	FixConfig  = "config"
	FixUpgrade = "upgrade"
	FixReissue = "reissue" // certificate re-issuance at next renewal
)

// Endpoint status values.
const (
	EndpointOK       = "ok"
	EndpointClosed   = "closed"   // connection refused: nothing listening
	EndpointFiltered = "filtered" // connect timed out
	EndpointError    = "error"    // reachable but probes failed (e.g. not TLS)
)

// ScanResult is the full result document (§5).
type ScanResult struct {
	ScanID     string     `json:"scan_id"`
	Target     string     `json:"target"`
	Sector     string     `json:"sector,omitempty"`
	Ports      string     `json:"port_profile"` // "standard" or "extended"
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Status     string     `json:"status"`
	Grade      string     `json:"grade,omitempty"`
	Error      string     `json:"error,omitempty"`
	DNS        DNSInfo    `json:"dns"`
	Endpoints  []Endpoint `json:"endpoints"`
	// Findings that belong to the domain rather than one endpoint (DNS).
	Findings []Finding `json:"findings"`
	Gaps     []string  `json:"gaps"`
	Summary  *Summary  `json:"summary,omitempty"`
	Scanner  string    `json:"scanner,omitempty"` // scanner name/version
}

// Summary holds the header-card counters.
type Summary struct {
	Endpoints   int    `json:"endpoints"`              // reachable endpoints
	QuantumSafe int    `json:"quantum_safe"`           // key exchange is quantum-safe, nothing above Low
	NeedConfig  int    `json:"need_config"`            // fixable by configuration
	NeedUpgrade int    `json:"need_upgrade"`           // needs a software upgrade
	SectorGrade string `json:"sector_grade,omitempty"` // grade with Medium treated as High (2030-deadline sectors)
}

// DNSInfo holds D1/D2 results.
type DNSInfo struct {
	IPs        []string `json:"ips"`
	SkippedIPs []string `json:"skipped_ips,omitempty"` // addresses never contacted, with the reason
	DNSSECAlg  *int     `json:"dnssec_alg"`
	DNSSECAlgs []int    `json:"dnssec_algs,omitempty"`
	DNSSECZone string   `json:"dnssec_zone,omitempty"`
	Probes     []Probe  `json:"probes,omitempty"`
}

// Endpoint is one IP × port.
type Endpoint struct {
	IP          string       `json:"ip"`
	Port        int          `json:"port"`
	Protocol    string       `json:"protocol"` // "tls" or "ssh"
	Status      string       `json:"status"`
	Grade       string       `json:"grade,omitempty"`
	TLS         *TLSInfo     `json:"tls,omitempty"`
	SSH         *SSHInfo     `json:"ssh,omitempty"`
	Fingerprint *Fingerprint `json:"fingerprint,omitempty"`
	Findings    []Finding    `json:"findings"`
	Probes      []Probe      `json:"probes"`
	DurationMS  int64        `json:"duration_ms"`
}

// Key returns "ip:port" (IPv6 bracketed).
func (e Endpoint) Key() string {
	if strings.Contains(e.IP, ":") {
		return "[" + e.IP + "]:" + strconv.Itoa(e.Port)
	}
	return e.IP + ":" + strconv.Itoa(e.Port)
}

// TLSInfo holds T1–T7 results.
type TLSInfo struct {
	Versions        []string `json:"versions"`
	PQCHybrid       bool     `json:"pqc_hybrid"`
	PQCGroups       []string `json:"pqc_groups"`
	NegotiatedGroup string   `json:"negotiated_group,omitempty"`
	TLS13Suite      string   `json:"tls13_suite,omitempty"`
	RSAKex          bool     `json:"rsa_kex"`
	RSAKexSuite     string   `json:"rsa_kex_suite,omitempty"`
	TLS12Suite      string   `json:"tls12_suite,omitempty"`
	TLS12Group      string   `json:"tls12_group,omitempty"`
	ALPN            string   `json:"alpn,omitempty"`
	Chain           []Cert   `json:"chain"`
	ChainTrusted    *bool    `json:"chain_trusted,omitempty"`
	ChainError      string   `json:"chain_error,omitempty"`
}

// Cert describes one certificate of the chain (T7).
type Cert struct {
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	KeyType   string   `json:"key_type"`           // RSA, ECDSA, Ed25519, ML-DSA, unknown
	KeyBits   int      `json:"key_bits,omitempty"` // RSA modulus size / curve size
	Curve     string   `json:"curve,omitempty"`
	SigAlg    string   `json:"sig_alg"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	SANs      []string `json:"sans,omitempty"`
	SHA256    string   `json:"sha256"`
}

// KeyLabel renders e.g. "RSA-2048" or "ECDSA P-256".
func (c Cert) KeyLabel() string {
	switch {
	case c.KeyType == "RSA" && c.KeyBits > 0:
		return "RSA-" + strconv.Itoa(c.KeyBits)
	case c.Curve != "":
		return c.KeyType + " " + c.Curve
	}
	return c.KeyType
}

// SSHInfo holds S1–S3 results.
type SSHInfo struct {
	Banner      string   `json:"banner"`
	Software    string   `json:"software,omitempty"` // e.g. OpenSSH
	Version     string   `json:"version,omitempty"`  // e.g. 9.6p1
	Kex         []string `json:"kex"`
	HostKey     []string `json:"hostkey"`
	Ciphers     []string `json:"ciphers,omitempty"`
	MACs        []string `json:"macs,omitempty"`
	PQCKex      []string `json:"pqc_kex"`
	HostKeyType string   `json:"hostkey_type,omitempty"`
	HostKeyBits int      `json:"hostkey_bits,omitempty"`
	HostKeySHA  string   `json:"hostkey_sha256,omitempty"`
}

// Fingerprint holds T8 results.
type Fingerprint struct {
	Server   string `json:"server,omitempty"`
	ALPN     string `json:"alpn,omitempty"`
	Platform string `json:"platform,omitempty"` // classified: nginx, apache, iis, go, cdn, mail, openssh, dropbear, unknown
	Vendor   string `json:"vendor,omitempty"`   // e.g. "Cloudflare", "Postfix"
	Via      string `json:"via,omitempty"`      // what the classification was based on
	Greeting string `json:"greeting,omitempty"` // mail server greeting line (465/993/995)
}

// Finding is one scored observation (§3). Evidence is mandatory.
type Finding struct {
	ID             string   `json:"id"`
	Severity       string   `json:"severity"`
	Title          string   `json:"title"`
	Explanation    string   `json:"explanation"`
	Recommendation string   `json:"recommendation"`
	Evidence       string   `json:"evidence"`
	Fix            string   `json:"fix"`
	Category       string   `json:"category"` // key_exchange, authentication, protocol, dns
	Endpoints      []string `json:"endpoints,omitempty"`
}

// Probe is one raw probe record: what was sent and what came back.
type Probe struct {
	ID         string `json:"id"`      // T1, T2 ... S2, D2, H1
	Name       string `json:"name"`    // human label
	Offered    string `json:"offered"` // what the scanner offered
	Result     string `json:"result"`  // what the server answered
	OK         bool   `json:"ok"`      // handshake/probe succeeded
	Error      bool   `json:"error"`   // probe could not be completed (counts as a gap)
	DurationMS int64  `json:"duration_ms"`
}
