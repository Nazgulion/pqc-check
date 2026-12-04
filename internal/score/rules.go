// Package score turns probe results into findings and grades (§3).
//
// Finding IDs are a stable vocabulary: CVEX reuses them for crypto libraries
// found in SBOMs, so never rename one; add new IDs instead.
package score

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/sshprobe"
	"github.com/Nazgulion/pqc-check/internal/tlsprobe"
)

// Finding IDs.
const (
	IDTLSRSAKex          = "TLS_RSA_KEX"
	IDTLSLegacyVersions  = "TLS_LEGACY_VERSIONS"
	IDCertWeakRSA        = "CERT_WEAK_RSA"
	IDTLS13Unsupported   = "TLS13_UNSUPPORTED"
	IDSSHTooOldForPQC    = "SSH_TOO_OLD_FOR_PQC"
	IDTLSNoPQCKex        = "TLS_NO_PQC_KEX"
	IDSSHPQCNotEnabled   = "SSH_PQC_NOT_ENABLED"
	IDSSHNoPQCKex        = "SSH_NO_PQC_KEX"
	IDTLSPQCNotPreferred = "TLS_PQC_NOT_PREFERRED"
	IDCertRSA2048        = "CERT_RSA_2048"
	IDSSHRSAHostKeyOnly  = "SSH_RSA_HOSTKEY_ONLY"
	IDDNSSECRSA          = "DNSSEC_RSA"
	IDCertClassical      = "CERT_CLASSICAL"
	IDCDNEdgeOnly        = "CDN_EDGE_ONLY"
	IDTLSPQCKex          = "TLS_PQC_KEX"
	IDSSHPQCKex          = "SSH_PQC_KEX"
	IDChecksIncomplete   = "CHECKS_INCOMPLETE"
)

const (
	catKex      = "key_exchange"
	catAuth     = "authentication"
	catProtocol = "protocol"
	catDNS      = "dns"
	catScope    = "scope"
)

// DeadlineSectors get the "Medium counts as High" banner (§3).
var DeadlineSectors = []string{"government", "finance", "health", "energy"}

// Sectors accepted by the scan form.
var Sectors = []string{"government", "finance", "health", "energy", "other"}

// evidence joins the named probes' "offered → result" lines.
func evidence(ep *model.Endpoint, ids ...string) string {
	var parts []string
	for _, id := range ids {
		for _, p := range ep.Probes {
			if p.ID == id {
				parts = append(parts, fmt.Sprintf("%s: %s → %s", p.ID, p.Offered, p.Result))
			}
		}
	}
	if len(parts) == 0 {
		return "derived from the endpoint's probe results"
	}
	return strings.Join(parts, " | ")
}

// errored reports whether a probe with one of these IDs ran but could not be
// completed (timeout, local failure). Its negative answer means "not
// checked", so no finding may rest on it.
func errored(ep *model.Endpoint, ids ...string) bool {
	for _, p := range ep.Probes {
		if p.Error && slices.Contains(ids, p.ID) {
			return true
		}
	}
	return false
}

func ran(ep *model.Endpoint, id string) bool {
	return slices.ContainsFunc(ep.Probes, func(p model.Probe) bool { return p.ID == id })
}

// Endpoint scores one reachable endpoint in place: findings and grade.
func Endpoint(ep *model.Endpoint) {
	ep.Findings = nil
	switch {
	case ep.TLS != nil:
		ep.Findings = tlsFindings(ep)
	case ep.SSH != nil:
		ep.Findings = sshFindings(ep)
	}
	if ep.Findings == nil {
		ep.Findings = []model.Finding{}
	}
	slices.SortStableFunc(ep.Findings, func(a, b model.Finding) int {
		return model.SeverityRank(b.Severity) - model.SeverityRank(a.Severity)
	})
	if ep.Status == model.EndpointOK {
		ep.Grade = Grade(ep.Findings)
	}
}

func platformOf(ep *model.Endpoint) (platform, vendor string) {
	if ep.Fingerprint == nil {
		return "unknown", ""
	}
	return ep.Fingerprint.Platform, ep.Fingerprint.Vendor
}

func tlsFindings(ep *model.Endpoint) []model.Finding {
	t := ep.TLS
	platform, vendor := platformOf(ep)
	var out []model.Finding
	add := func(f model.Finding) { out = append(out, f) }

	has := func(v string) bool { return slices.Contains(t.Versions, v) }
	has13 := has("1.3")
	legacy := has("1.0") || has("1.1")

	// --- Critical ---
	if t.RSAKex {
		add(model.Finding{
			ID: IDTLSRSAKex, Severity: model.SevCritical, Category: catKex, Fix: model.FixConfig,
			Title:          "RSA key transport accepted (no forward secrecy)",
			Explanation:    "Clients may send the session key encrypted with the server's RSA key. Anyone who records the traffic and later gets that key (or a quantum computer) can decrypt all of it.",
			Recommendation: recRSAKex(platform),
			Evidence:       evidence(ep, "T5"),
		})
	}
	if legacy {
		var vs []string
		for _, v := range []string{"1.0", "1.1"} {
			if has(v) {
				vs = append(vs, "TLS "+v)
			}
		}
		add(model.Finding{
			ID: IDTLSLegacyVersions, Severity: model.SevCritical, Category: catProtocol, Fix: model.FixConfig,
			Title:          "Obsolete TLS versions enabled",
			Explanation:    strings.Join(vs, " and ") + " are deprecated (RFC 8996) and have known weaknesses. Current browsers no longer use them.",
			Recommendation: recLegacy(platform),
			Evidence:       evidence(ep, "T1/1.0", "T1/1.1"),
		})
	}
	var leaf *model.Cert
	if len(t.Chain) > 0 {
		leaf = &t.Chain[0]
	}
	if leaf != nil && leaf.KeyType == "RSA" && leaf.KeyBits > 0 && leaf.KeyBits < 2048 {
		add(model.Finding{
			ID: IDCertWeakRSA, Severity: model.SevCritical, Category: catAuth, Fix: model.FixReissue,
			Title:          "Weak RSA key",
			Explanation:    fmt.Sprintf("The certificate's RSA key is %d bits. Keys under 2,048 bits can be broken with today's computers.", leaf.KeyBits),
			Recommendation: "Reissue the certificate with RSA ≥ 3072 bits or ECDSA P-256/P-384.",
			Evidence:       evidence(ep, "T7"),
		})
	}

	// --- High ---
	// "No TLS 1.3" needs a real answer: from T1/1.3, or from the TLS 1.3
	// handshake T3 when T1/1.3 got none.
	known13 := !errored(ep, "T1/1.3") || (ran(ep, "T3") && !errored(ep, "T3"))
	if !has13 && known13 {
		add(model.Finding{
			ID: IDTLS13Unsupported, Severity: model.SevHigh, Category: catKex, Fix: model.FixUpgrade,
			Title:          "PQC impossible: TLS 1.3 required",
			Explanation:    "Quantum-safe key exchange only exists in TLS 1.3. Until it is enabled, traffic to this endpoint can't be protected against future quantum decryption.",
			Recommendation: recTLS13(platform, vendor),
			Evidence:       evidence(ep, "T1/1.3"),
		})
	}

	// --- Medium ---
	// T2 is the X25519MLKEM768-only handshake; if it got no answer (and no
	// other probe proved support), hybrid support is unknown, not absent.
	if has13 && !t.PQCHybrid && !errored(ep, "T2") {
		expl := "Traffic recorded today could be decrypted by a future quantum computer (\"harvest now, decrypt later\")."
		if len(t.PQCGroups) > 0 {
			expl += " The server supports " + strings.Join(t.PQCGroups, ", ") + ", but not X25519MLKEM768, which is what browsers offer."
		}
		fix := model.FixUpgrade
		if platform == "cdn" {
			fix = model.FixConfig
		}
		add(model.Finding{
			ID: IDTLSNoPQCKex, Severity: model.SevMedium, Category: catKex, Fix: fix,
			Title:          "No quantum-safe key exchange",
			Explanation:    expl,
			Recommendation: recNoPQC(platform, vendor),
			Evidence:       evidence(ep, "T2"),
		})
	}
	preferredPQ := tlsprobe.IsPQGroupName(t.NegotiatedGroup)
	if t.PQCHybrid && t.NegotiatedGroup != "" && !preferredPQ {
		add(model.Finding{
			ID: IDTLSPQCNotPreferred, Severity: model.SevMedium, Category: catKex, Fix: model.FixConfig,
			Title:          "PQC supported but not preferred",
			Explanation:    "The server supports quantum-safe key exchange, but when a browser offers both it picks " + t.NegotiatedGroup + ", so visitors don't get the protection.",
			Recommendation: recPreference(platform),
			Evidence:       evidence(ep, "T3", "T2"),
		})
	}

	// --- Low / Info: the certificate ---
	if leaf != nil {
		switch {
		case leaf.KeyType == "RSA" && leaf.KeyBits >= 2048 && leaf.KeyBits < 3072:
			add(model.Finding{
				ID: IDCertRSA2048, Severity: model.SevLow, Category: catAuth, Fix: model.FixReissue,
				Title:          "RSA-2048 is below the 3,072-bit stopgap",
				Explanation:    "RSA-2048 is fine today, but NIST plans to deprecate it after 2030. 3,072 bits (or ECDSA) is the stopgap until post-quantum certificates are available.",
				Recommendation: "Use RSA-3072 or ECDSA at the next renewal; plan for ML-DSA certificates once public CAs issue them.",
				Evidence:       evidence(ep, "T7"),
			})
		case leaf.KeyType == "RSA" && leaf.KeyBits >= 3072, leaf.KeyType == "ECDSA", leaf.KeyType == "Ed25519", leaf.KeyType == "Ed448":
			add(model.Finding{
				ID: IDCertClassical, Severity: model.SevInfo, Category: catAuth, Fix: model.FixNone,
				Title:          "Classical certificate (expected)",
				Explanation:    "The certificate (" + leaf.KeyLabel() + ") uses classical cryptography, like every publicly trusted certificate today. A quantum computer could forge it, but only in real time; recorded traffic is not at risk.",
				Recommendation: "No action now; PQC certificates are not yet available from public CAs.",
				Evidence:       evidence(ep, "T7"),
			})
		}
	}

	if platform == "cdn" {
		add(model.Finding{
			ID: IDCDNEdgeOnly, Severity: model.SevInfo, Category: catScope, Fix: model.FixNone,
			Title:          "CDN edge measured, origin not visible",
			Explanation:    "This endpoint is a " + orDefault(vendor, "CDN") + " edge server. The connection from the CDN to your own servers can't be seen from outside and needs its own check.",
			Recommendation: "Check the origin connection separately: the CDN's origin TLS settings, and the origin server itself.",
			Evidence:       evidence(ep, "T8"),
		})
	}

	// --- Pass --- (only when the checks that could spoil it all answered)
	if t.PQCHybrid && preferredPQ && !t.RSAKex && !legacy && !errored(ep, "T5", "T1/1.0", "T1/1.1") {
		add(model.Finding{
			ID: IDTLSPQCKex, Severity: model.SevPass, Category: catKex, Fix: model.FixNone,
			Title:          "Quantum-safe key exchange",
			Explanation:    "Connections use hybrid post-quantum key exchange (" + t.NegotiatedGroup + "), so recorded traffic stays protected against future quantum computers.",
			Recommendation: "—",
			Evidence:       evidence(ep, "T2", "T3"),
		})
	}

	// --- Info: checks that could not be completed ---
	var missing, missingIDs []string
	for _, p := range ep.Probes {
		if p.Error && strings.HasPrefix(p.ID, "T") {
			missing = append(missing, p.ID+" ("+p.Name+"): "+p.Result)
			missingIDs = append(missingIDs, p.ID)
		}
	}
	if len(missing) > 0 {
		add(model.Finding{
			ID: IDChecksIncomplete, Severity: model.SevInfo, Category: catScope, Fix: model.FixNone,
			Title:          "Some checks did not complete",
			Explanation:    "These checks got no usable answer, so the findings that depend on them are missing and the grade may look better than the real configuration: " + strings.Join(missing, "; ") + ".",
			Recommendation: "Scan again later. If the same checks keep failing, a firewall, load balancer or rate limit may be dropping some handshakes.",
			Evidence:       evidence(ep, missingIDs...),
		})
	}
	return out
}

func sshFindings(ep *model.Endpoint) []model.Finding {
	s := ep.SSH
	var out []model.Finding
	add := func(f model.Finding) { out = append(out, f) }
	isOpenSSH := s.Software == "OpenSSH"
	maj, minor, verOK := sshprobe.OpenSSHVersion(s.Version)
	atLeast := func(a, b int) bool { return verOK && (maj > a || (maj == a && minor >= b)) }

	if len(s.Kex) > 0 && len(s.PQCKex) == 0 {
		switch {
		case isOpenSSH && verOK && !atLeast(9, 0):
			add(model.Finding{
				ID: IDSSHTooOldForPQC, Severity: model.SevHigh, Category: catKex, Fix: model.FixUpgrade,
				Title:          "SSH too old for quantum-safe key exchange",
				Explanation:    "OpenSSH " + s.Version + " predates quantum-safe key exchange (on by default since 9.0). Recorded SSH sessions could be decrypted by a future quantum computer.",
				Recommendation: "Upgrade to OpenSSH ≥ 9.9 (10.x preferred, where mlkem768x25519-sha256 is the default).",
				Evidence:       evidence(ep, "S1", "S2"),
			})
		case isOpenSSH && verOK:
			rec := "Add mlkem768x25519-sha256 to KexAlgorithms in sshd_config, e.g. `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`, then reload sshd."
			if !atLeast(9, 9) {
				rec = "Add sntrup761x25519-sha512@openssh.com to KexAlgorithms in sshd_config, or upgrade to OpenSSH ≥ 9.9 for mlkem768x25519-sha256 (the default in 10.x)."
			}
			add(model.Finding{
				ID: IDSSHPQCNotEnabled, Severity: model.SevMedium, Category: catKex, Fix: model.FixConfig,
				Title:          "PQC kex available but not enabled",
				Explanation:    "This OpenSSH version supports quantum-safe key exchange, but the server's configuration doesn't offer it.",
				Recommendation: rec,
				Evidence:       evidence(ep, "S1", "S2"),
			})
		default:
			rec := "Upgrade the SSH server to a version that supports mlkem768x25519-sha256 or sntrup761x25519-sha512 (for example OpenSSH ≥ 9.9), or ask the vendor."
			if s.Software == "Dropbear" {
				rec = "Upgrade to Dropbear ≥ 2025.87, which enables mlkem768x25519-sha256 and sntrup761x25519-sha512 by default."
			}
			add(model.Finding{
				ID: IDSSHNoPQCKex, Severity: model.SevMedium, Category: catKex, Fix: model.FixUpgrade,
				Title:          "No quantum-safe SSH key exchange",
				Explanation:    "The SSH server (" + orDefault(s.Software, "unknown software") + ") offers no quantum-safe key exchange. Recorded sessions could be decrypted by a future quantum computer.",
				Recommendation: rec,
				Evidence:       evidence(ep, "S1", "S2"),
			})
		}
	}

	if len(s.HostKey) > 0 && allRSA(s.HostKey) {
		ev := evidence(ep, "S2", "S3")
		add(model.Finding{
			ID: IDSSHRSAHostKeyOnly, Severity: model.SevLow, Category: catAuth, Fix: model.FixConfig,
			Title:          "RSA-only SSH host key",
			Explanation:    "The server can only prove its identity with an RSA key. Adding an Ed25519 key is easy and makes later migration to post-quantum host keys simpler.",
			Recommendation: "Add an Ed25519 host key: `ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''` and a matching `HostKey` line in sshd_config.",
			Evidence:       ev,
		})
	}

	if len(s.PQCKex) > 0 {
		add(model.Finding{
			ID: IDSSHPQCKex, Severity: model.SevPass, Category: catKex, Fix: model.FixNone,
			Title:          "Quantum-safe key exchange",
			Explanation:    "The SSH server offers " + strings.Join(s.PQCKex, ", ") + "; current SSH clients will use it.",
			Recommendation: "—",
			Evidence:       evidence(ep, "S2"),
		})
	}
	return out
}

func allRSA(algs []string) bool {
	for _, a := range algs {
		base := strings.TrimSuffix(a, "-cert-v01@openssh.com")
		if base != "ssh-rsa" && base != "rsa-sha2-256" && base != "rsa-sha2-512" {
			return false
		}
	}
	return true
}

// DNS returns domain-level findings for the DNSSEC result (D2).
func DNS(d model.DNSInfo, isRSA func(int) bool) []model.Finding {
	var out []model.Finding
	var rsa []int
	for _, a := range d.DNSSECAlgs {
		if isRSA(a) {
			rsa = append(rsa, a)
		}
	}
	if len(rsa) > 0 {
		ev := "D2: DNSKEY lookup"
		for _, p := range d.Probes {
			if p.ID == "D2" {
				ev = fmt.Sprintf("D2: %s → %s", p.Offered, p.Result)
			}
		}
		out = append(out, model.Finding{
			ID: IDDNSSECRSA, Severity: model.SevInfo, Category: catDNS, Fix: model.FixNone,
			Title:          "DNSSEC uses RSA",
			Explanation:    "Your DNS records are signed with RSA. No post-quantum DNSSEC algorithm has been standardised yet.",
			Recommendation: "No action yet; monitor IETF work on post-quantum DNSSEC.",
			Evidence:       ev,
		})
	}
	return out
}

// Grade maps the worst finding to a letter (§3 "Grades").
func Grade(fs []model.Finding) string {
	worst := 0
	for _, f := range fs {
		worst = max(worst, model.SeverityRank(f.Severity))
	}
	return gradeForRank(worst)
}

func gradeForRank(r int) string {
	switch r {
	case 5:
		return "F"
	case 4:
		return "D"
	case 3:
		return "C"
	case 2:
		return "B"
	}
	return "A"
}

var gradeOrder = map[string]int{"A": 1, "B": 2, "C": 3, "D": 4, "F": 5}

// WorseGrade returns the worse of two letter grades ("" counts as none).
func WorseGrade(a, b string) string {
	if gradeOrder[b] > gradeOrder[a] {
		return b
	}
	return a
}

// Finalize sets the domain grade (worst endpoint), the domain-level
// findings and the summary counters.
func Finalize(res *model.ScanResult) {
	grade := ""
	sum := &model.Summary{}
	sectorRank := 0
	for i := range res.Endpoints {
		ep := &res.Endpoints[i]
		if ep.Status != model.EndpointOK {
			continue
		}
		sum.Endpoints++
		grade = WorseGrade(grade, ep.Grade)
		hasPass, worst, upgrade, config := false, 0, false, false
		for _, f := range ep.Findings {
			r := model.SeverityRank(f.Severity)
			worst = max(worst, r)
			if f.Severity == model.SevPass && f.Category == catKex {
				hasPass = true
			}
			if r >= model.SeverityRank(model.SevMedium) {
				switch f.Fix {
				case model.FixUpgrade:
					upgrade = true
				case model.FixConfig, model.FixReissue:
					config = true
				}
			}
			if f.Severity == model.SevMedium {
				r = model.SeverityRank(model.SevHigh)
			}
			sectorRank = max(sectorRank, r)
		}
		switch {
		case hasPass && worst < model.SeverityRank(model.SevMedium):
			sum.QuantumSafe++
		case upgrade:
			sum.NeedUpgrade++
		case config:
			sum.NeedConfig++
		}
	}
	for _, f := range res.Findings {
		grade = WorseGrade(grade, Grade([]model.Finding{f}))
	}
	if sum.Endpoints > 0 {
		res.Grade = grade
		if slices.Contains(DeadlineSectors, res.Sector) {
			sum.SectorGrade = gradeForRank(sectorRank)
		}
	}
	res.Summary = sum
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
