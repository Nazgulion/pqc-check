package score

import (
	"slices"
	"testing"

	"github.com/Nazgulion/pqc-check/internal/model"
)

func withProbes(ep *model.Endpoint, ps ...model.Probe) *model.Endpoint {
	ep.Probes = ps
	return ep
}

func errProbe(id string) model.Probe {
	return model.Probe{ID: id, Name: id, Result: "no answer before the handshake timeout", Error: true}
}

// An errored probe's negative answer must not become a finding, must not
// produce a pass it could have spoiled, and must show up as incomplete.
func TestErroredProbesAreNotChecked(t *testing.T) {
	ec := []model.Cert{{KeyType: "ECDSA", KeyBits: 256, Curve: "P-256"}}

	// T1/1.3 timed out and no TLS 1.3 handshake answered: no High finding.
	ep := withProbes(tlsEP(model.TLSInfo{Versions: []string{"1.2"}, Chain: ec}, "nginx"), errProbe("T1/1.3"))
	Endpoint(ep)
	if got := ids(ep.Findings); slices.Contains(got, IDTLS13Unsupported) || !slices.Contains(got, IDChecksIncomplete) {
		t.Errorf("T1/1.3 errored: findings %v", got)
	}
	if ep.Grade != "A" {
		t.Errorf("grade %s", ep.Grade)
	}

	// ...but a TLS 1.3 handshake (T3) that was refused does settle it.
	ep = withProbes(tlsEP(model.TLSInfo{Versions: []string{"1.2"}, Chain: ec}, "nginx"),
		errProbe("T1/1.3"), model.Probe{ID: "T3", Result: "server refused: alert protocol version"})
	Endpoint(ep)
	if !slices.Contains(ids(ep.Findings), IDTLS13Unsupported) {
		t.Errorf("T3 refused: findings %v", ids(ep.Findings))
	}

	// T2 timed out: hybrid support unknown, so no "No quantum-safe key exchange".
	ep = withProbes(tlsEP(model.TLSInfo{Versions: []string{"1.3", "1.2"}, NegotiatedGroup: "X25519", Chain: ec}, "nginx"),
		errProbe("T2"), model.Probe{ID: "T3", OK: true})
	Endpoint(ep)
	if got := ids(ep.Findings); slices.Contains(got, IDTLSNoPQCKex) || !slices.Contains(got, IDChecksIncomplete) {
		t.Errorf("T2 errored: findings %v", got)
	}

	// T5 timed out: RSA key transport unknown, so no pass.
	ep = withProbes(tlsEP(model.TLSInfo{Versions: []string{"1.3", "1.2"}, PQCHybrid: true, PQCGroups: []string{"X25519MLKEM768"},
		NegotiatedGroup: "X25519MLKEM768", Chain: ec}, "nginx"), errProbe("T5"))
	Endpoint(ep)
	if got := ids(ep.Findings); slices.Contains(got, IDTLSPQCKex) || !slices.Contains(got, IDChecksIncomplete) {
		t.Errorf("T5 errored: findings %v", got)
	}

	// A clean refusal of T2 still yields the Medium finding.
	ep = withProbes(tlsEP(model.TLSInfo{Versions: []string{"1.3"}, NegotiatedGroup: "X25519", Chain: ec}, "nginx"),
		model.Probe{ID: "T2", Result: "server refused: alert handshake failure"})
	Endpoint(ep)
	if got := ids(ep.Findings); !slices.Contains(got, IDTLSNoPQCKex) || slices.Contains(got, IDChecksIncomplete) {
		t.Errorf("T2 refused: findings %v", got)
	}
}
