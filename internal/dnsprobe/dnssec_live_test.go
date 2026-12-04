//go:build live

package dnsprobe

import (
	"context"
	"testing"
)

// go test -tags live -v ./internal/dnsprobe
func TestLiveDNSSEC(t *testing.T) {
	for _, h := range []string{"www.cloudflare.com", "ietf.org", "www.google.com", "badssl.com"} {
		r := DNSSEC(context.Background(), h, nil)
		alg := -1
		if r.Alg != nil {
			alg = *r.Alg
		}
		t.Logf("%-20s zone=%-15s alg=%d algs=%v %dms result=%s gap=%q", h, r.Zone, alg, r.Algs, r.Probe.DurationMS, r.Probe.Result, r.Gap)
	}
}
