package score

import (
	"slices"
	"testing"

	"github.com/Nazgulion/pqc-check/internal/model"
)

func ids(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func tlsEP(t model.TLSInfo, platform string) *model.Endpoint {
	return &model.Endpoint{IP: "1.2.3.4", Port: 443, Protocol: "tls", Status: model.EndpointOK, TLS: &t,
		Fingerprint: &model.Fingerprint{Platform: platform}}
}

func TestTLSRules(t *testing.T) {
	ec := []model.Cert{{KeyType: "ECDSA", KeyBits: 256, Curve: "P-256"}}
	cases := []struct {
		name      string
		tls       model.TLSInfo
		platform  string
		grade     string
		want, not []string
	}{
		{"hybrid preferred", model.TLSInfo{Versions: []string{"1.3", "1.2"}, PQCHybrid: true, NegotiatedGroup: "X25519MLKEM768", Chain: ec},
			"nginx", "A", []string{IDTLSPQCKex, IDCertClassical}, []string{IDTLSNoPQCKex}},
		{"no PQC", model.TLSInfo{Versions: []string{"1.3", "1.2"}, NegotiatedGroup: "X25519", Chain: ec},
			"nginx", "C", []string{IDTLSNoPQCKex}, []string{IDTLSPQCKex}},
		{"not preferred", model.TLSInfo{Versions: []string{"1.3"}, PQCHybrid: true, NegotiatedGroup: "X25519", Chain: ec},
			"", "C", []string{IDTLSPQCNotPreferred}, []string{IDTLSPQCKex}},
		{"no TLS 1.3", model.TLSInfo{Versions: []string{"1.2"}, Chain: []model.Cert{{KeyType: "RSA", KeyBits: 2048}}},
			"", "D", []string{IDTLS13Unsupported, IDCertRSA2048}, []string{IDTLSNoPQCKex}},
		{"rsa kex + legacy", model.TLSInfo{Versions: []string{"1.3", "1.2", "1.0"}, PQCHybrid: true, NegotiatedGroup: "X25519MLKEM768", RSAKex: true, Chain: ec},
			"cdn", "F", []string{IDTLSRSAKex, IDTLSLegacyVersions, IDCDNEdgeOnly}, []string{IDTLSPQCKex}},
		{"weak rsa", model.TLSInfo{Versions: []string{"1.3"}, PQCHybrid: true, NegotiatedGroup: "X25519MLKEM768", Chain: []model.Cert{{KeyType: "RSA", KeyBits: 1024}}},
			"", "F", []string{IDCertWeakRSA}, nil},
		{"rsa 4096", model.TLSInfo{Versions: []string{"1.3"}, PQCHybrid: true, NegotiatedGroup: "X25519MLKEM768", Chain: []model.Cert{{KeyType: "RSA", KeyBits: 4096}}},
			"", "A", []string{IDCertClassical, IDTLSPQCKex}, []string{IDCertRSA2048}},
	}
	for _, c := range cases {
		ep := tlsEP(c.tls, c.platform)
		Endpoint(ep)
		got := ids(ep.Findings)
		if ep.Grade != c.grade {
			t.Errorf("%s: grade %s, want %s (%v)", c.name, ep.Grade, c.grade, got)
		}
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: missing %s in %v", c.name, w, got)
			}
		}
		for _, n := range c.not {
			if slices.Contains(got, n) {
				t.Errorf("%s: unexpected %s in %v", c.name, n, got)
			}
		}
		for _, f := range ep.Findings {
			if f.Evidence == "" || f.Title == "" || f.Recommendation == "" {
				t.Errorf("%s: incomplete finding %+v", c.name, f)
			}
		}
	}
}

func TestSSHRules(t *testing.T) {
	cases := []struct {
		banner, sw, ver string
		kex, hostkey    []string
		pqc             []string
		want            string
		grade           string
	}{
		{"SSH-2.0-OpenSSH_8.4p1", "OpenSSH", "8.4p1", []string{"curve25519-sha256"}, []string{"ssh-ed25519"}, nil, IDSSHTooOldForPQC, "D"},
		{"SSH-2.0-OpenSSH_9.6p1", "OpenSSH", "9.6p1", []string{"curve25519-sha256"}, []string{"ssh-ed25519"}, nil, IDSSHPQCNotEnabled, "C"},
		{"SSH-2.0-dropbear_2022.83", "Dropbear", "2022.83", []string{"curve25519-sha256"}, []string{"ssh-ed25519"}, nil, IDSSHNoPQCKex, "C"},
		{"SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", []string{"mlkem768x25519-sha256"}, []string{"rsa-sha2-512", "rsa-sha2-256"}, []string{"mlkem768x25519-sha256"}, IDSSHRSAHostKeyOnly, "B"},
		{"SSH-2.0-OpenSSH_10.0", "OpenSSH", "10.0", []string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"}, []string{"mlkem768x25519-sha256"}, IDSSHPQCKex, "A"},
	}
	for _, c := range cases {
		ep := &model.Endpoint{IP: "1.2.3.4", Port: 22, Protocol: "ssh", Status: model.EndpointOK,
			SSH: &model.SSHInfo{Banner: c.banner, Software: c.sw, Version: c.ver, Kex: c.kex, HostKey: c.hostkey, PQCKex: c.pqc}}
		Endpoint(ep)
		if got := ids(ep.Findings); !slices.Contains(got, c.want) || ep.Grade != c.grade {
			t.Errorf("%s: %v grade %s, want %s grade %s", c.banner, got, ep.Grade, c.want, c.grade)
		}
	}
}

func TestFinalize(t *testing.T) {
	good := tlsEP(model.TLSInfo{Versions: []string{"1.3"}, PQCHybrid: true, NegotiatedGroup: "X25519MLKEM768",
		Chain: []model.Cert{{KeyType: "ECDSA", Curve: "P-256"}}}, "nginx")
	noPQ := tlsEP(model.TLSInfo{Versions: []string{"1.3"}, NegotiatedGroup: "X25519"}, "nginx")
	notPref := tlsEP(model.TLSInfo{Versions: []string{"1.3"}, PQCHybrid: true, NegotiatedGroup: "X25519"}, "nginx")
	closed := &model.Endpoint{Status: model.EndpointClosed}
	for _, e := range []*model.Endpoint{good, noPQ, notPref} {
		Endpoint(e)
	}
	r := &model.ScanResult{Sector: "finance", Endpoints: []model.Endpoint{*good, *noPQ, *notPref, *closed}}
	Finalize(r)
	s := r.Summary
	if r.Grade != "C" || s.Endpoints != 3 || s.QuantumSafe != 1 || s.NeedUpgrade != 1 || s.NeedConfig != 1 || s.SectorGrade != "D" {
		t.Errorf("grade %s summary %+v", r.Grade, s)
	}
}
