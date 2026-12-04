package main

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nazgulion/pqc-check/internal/dnsprobe"
	"github.com/Nazgulion/pqc-check/internal/model"
)

const textWidth = 96

var gradeMeaning = map[string]string{
	"A": "Quantum-safe key exchange, nothing to fix",
	"B": "Minor improvements to plan",
	"C": "Quantum-safe key exchange missing or not used",
	"D": "Software too old for quantum-safe encryption",
	"F": "Serious weaknesses to fix now",
}

var portNames = map[int]string{443: "HTTPS", 8443: "HTTPS-alt", 465: "SMTPS", 993: "IMAPS", 995: "POP3S"}

// --- facts about one endpoint, shared by the text and Markdown reports -----

func serviceName(e model.Endpoint) string {
	if e.Protocol == "ssh" {
		return "SSH"
	}
	if n, ok := portNames[e.Port]; ok {
		return n
	}
	return "TLS"
}

func tlsMax(e model.Endpoint) string {
	if e.TLS != nil && len(e.TLS.Versions) > 0 {
		return e.TLS.Versions[0]
	}
	return "-"
}

// quantumSafe reports whether the endpoint's key exchange is quantum-safe.
func quantumSafe(e model.Endpoint) (safe, known bool) {
	switch {
	case e.TLS != nil:
		return e.TLS.PQCHybrid, true
	case e.SSH != nil:
		return len(e.SSH.PQCKex) > 0, true
	}
	return false, false
}

// keyExchange is what a current client negotiates (TLS) or the best
// method the server offers (SSH).
func keyExchange(e model.Endpoint) string {
	switch {
	case e.TLS != nil && e.TLS.NegotiatedGroup != "":
		return clean(e.TLS.NegotiatedGroup)
	case e.SSH != nil && len(e.SSH.PQCKex) > 0:
		return clean(e.SSH.PQCKex[0])
	case e.SSH != nil && len(e.SSH.Kex) > 0:
		return clean(e.SSH.Kex[0])
	}
	return "-"
}

func keyLabel(e model.Endpoint) string {
	if e.TLS != nil && len(e.TLS.Chain) > 0 {
		return clean(e.TLS.Chain[0].KeyLabel())
	}
	if s := e.SSH; s != nil {
		if s.HostKeyType == "ssh-rsa" && s.HostKeyBits > 0 {
			return "RSA-" + strconv.Itoa(s.HostKeyBits)
		}
		for _, want := range []struct{ sub, label string }{{"ed25519", "Ed25519"}, {"ecdsa", "ECDSA"}, {"rsa", "RSA"}} {
			if slices.ContainsFunc(s.HostKey, func(a string) bool { return strings.Contains(a, want.sub) }) {
				return want.label
			}
		}
	}
	return "-"
}

func serverName(e model.Endpoint) string {
	if s := e.SSH; s != nil && s.Software != "" {
		return clean(strings.TrimSpace(s.Software + " " + s.Version))
	}
	if f := e.Fingerprint; f != nil {
		if f.Vendor != "" {
			return clean(f.Vendor)
		}
		if f.Server != "" {
			return clean(f.Server)
		}
	}
	return "-"
}

func statusWord(status string) string {
	switch status {
	case model.EndpointClosed:
		return "closed"
	case model.EndpointFiltered:
		return "no response"
	case model.EndpointError:
		return "not TLS/SSH, or the handshake failed"
	}
	return status
}

func splitReachable(r *model.ScanResult) (up, down []model.Endpoint) {
	for _, e := range r.Endpoints {
		if e.Status == model.EndpointOK {
			up = append(up, e)
		} else {
			down = append(down, e)
		}
	}
	return up, down
}

func dnssecText(d model.DNSInfo) string {
	if d.DNSSECAlg != nil {
		var names []string
		for _, a := range d.DNSSECAlgs {
			names = append(names, dnsprobe.AlgName(a))
		}
		if len(names) == 0 {
			names = []string{dnsprobe.AlgName(*d.DNSSECAlg)}
		}
		return strings.Join(names, ", ") + " on zone " + clean(d.DNSSECZone)
	}
	for _, p := range d.Probes {
		if p.ID == "D2" {
			if p.Error {
				return "lookup failed"
			}
			if d.DNSSECZone != "" {
				return "not signed (zone " + clean(d.DNSSECZone) + ")"
			}
			return "not signed"
		}
	}
	return "not checked"
}

func isIPTarget(r *model.ScanResult) bool {
	for _, p := range r.DNS.Probes {
		if p.ID == "D1" && strings.HasPrefix(p.Offered, "none:") {
			return true
		}
	}
	return false
}

func duration(r *model.ScanResult) string {
	if r.StartedAt == nil || r.FinishedAt == nil {
		return ""
	}
	return r.FinishedAt.Sub(*r.StartedAt).Round(100 * time.Millisecond).String()
}

func finishedAt(r *model.ScanResult) string {
	if r.FinishedAt == nil {
		return ""
	}
	return r.FinishedAt.Local().Format("2006-01-02 15:04 MST")
}

// --- findings, grouped by ID across endpoints -------------------------------

type fixGroup struct {
	rec string
	eps []string
}

type findingGroup struct {
	f        model.Finding // first occurrence: ID, severity, title, explanation
	affects  []string
	fixes    []fixGroup
	evidence []string
}

func groupFindings(r *model.ScanResult) []*findingGroup {
	var order []*findingGroup
	byID := map[string]*findingGroup{}
	add := func(f model.Finding, ep string) {
		g := byID[f.ID]
		if g == nil {
			g = &findingGroup{f: f}
			byID[f.ID] = g
			order = append(order, g)
		}
		g.affects = append(g.affects, ep)
		if f.Evidence != "" {
			g.evidence = append(g.evidence, ep+" · "+clean(f.Evidence))
		}
		rec := clean(f.Recommendation)
		for i := range g.fixes {
			if g.fixes[i].rec == rec {
				g.fixes[i].eps = append(g.fixes[i].eps, ep)
				return
			}
		}
		g.fixes = append(g.fixes, fixGroup{rec: rec, eps: []string{ep}})
	}
	for _, e := range r.Endpoints {
		for _, f := range e.Findings {
			add(f, e.Key())
		}
	}
	for _, f := range r.Findings {
		add(f, "DNS")
	}
	slices.SortStableFunc(order, func(a, b *findingGroup) int {
		return model.SeverityRank(b.f.Severity) - model.SeverityRank(a.f.Severity)
	})
	return order
}

// --- text report ---------------------------------------------------------------

func writeText(w io.Writer, r *model.ScanResult, c palette, verbose bool) {
	fmt.Fprintln(w, c.bold(clean(r.Target)))
	const ind = "  "
	if r.Grade == "" {
		fmt.Fprintf(w, "%s%s %s\n", ind, c.red("Could not scan:"), clean(r.Error))
		writeGaps(w, r, c)
		return
	}

	fmt.Fprintf(w, "%sGrade %s  %s\n", ind, c.grade(r.Grade), gradeMeaning[r.Grade])
	if s := r.Summary; s != nil {
		if s.SectorGrade != "" {
			fmt.Fprintf(w, "%sSector grade %s  (%s has a 2030 deadline: Medium findings count as High)\n", ind, c.grade(s.SectorGrade), r.Sector)
		}
		fmt.Fprintf(w, "%s%d reachable endpoint(s): %d quantum-safe, %d need a config change, %d need an upgrade\n",
			ind, s.Endpoints, s.QuantumSafe, s.NeedConfig, s.NeedUpgrade)
	}
	if isIPTarget(r) {
		fmt.Fprintf(w, "%sAddress %s\n", ind, clean(r.Target))
	} else {
		fmt.Fprintf(w, "%sDNS %s · DNSSEC: %s\n", ind, clean(strings.Join(r.DNS.IPs, ", ")), dnssecText(r.DNS))
	}
	status := r.Status
	if status == model.StatusDegraded {
		status = "some checks could not finish"
	}
	fmt.Fprintf(w, "%s%s\n", ind, c.dim(fmt.Sprintf("Finished %s in %s · %s · %s", finishedAt(r), duration(r), status, clean(r.Scanner))))

	up, down := splitReachable(r)
	if len(up) > 0 {
		fmt.Fprintln(w)
		rows := [][]string{{c.dim("ENDPOINT"), c.dim("SERVICE"), c.dim("TLS"), c.dim("QUANTUM-SAFE"), c.dim("KEY EXCHANGE"), c.dim("CERT / HOST KEY"), c.dim("SERVER"), c.dim("GRADE")}}
		for _, e := range up {
			qs := "-"
			if safe, known := quantumSafe(e); known {
				qs = c.yesNo(safe)
			}
			rows = append(rows, []string{e.Key(), serviceName(e), tlsMax(e), qs, keyExchange(e), keyLabel(e), serverName(e), c.grade(e.Grade)})
		}
		table(w, ind, rows)
	}
	if len(down) > 0 {
		var parts []string
		for _, e := range down {
			parts = append(parts, e.Key()+" ("+statusWord(e.Status)+")")
		}
		for i, line := range wrapText("Not reachable: "+strings.Join(parts, ", "), textWidth) {
			if i > 0 {
				line = "  " + line
			}
			fmt.Fprintln(w, ind+c.dim(line))
		}
	}

	groups := groupFindings(r)
	if len(groups) > 0 {
		fmt.Fprintf(w, "\n%s%s\n", ind, c.bold("FINDINGS"))
	}
	const hang = "            " // ind + 10-character severity column
	// para wraps label+text as plain text, then adds color: a cyan label,
	// highlighted `code` spans, or (dim) a uniformly dimmed paragraph.
	para := func(label, text string, dim bool) {
		inCode := false
		for i, line := range wrapText(label+text, textWidth-len(hang)) {
			switch {
			case dim:
				line = c.dim(line)
			case i == 0 && label != "" && strings.HasPrefix(line, label):
				line = c.cyan(label) + c.code(line[len(label):], &inCode)
			default:
				line = c.code(line, &inCode)
			}
			fmt.Fprintln(w, hang+line)
		}
	}
	for _, g := range groups {
		sev := c.severity(g.f.Severity)
		pad := strings.Repeat(" ", max(1, 10-visibleLen(sev)))
		if g.f.Severity == model.SevPass && !verbose {
			fmt.Fprintf(w, "%s%s%s%s · %s\n", ind, sev, pad, g.f.Title, strings.Join(g.affects, ", "))
			continue
		}
		fmt.Fprintf(w, "%s%s%s%s\n", ind, sev, pad, c.bold(g.f.Title))
		para("Affects: ", strings.Join(g.affects, ", "), false)
		if g.f.Severity != model.SevInfo || verbose {
			para("", clean(g.f.Explanation), false)
		}
		for _, fx := range g.fixes {
			if fx.rec == "" || fx.rec == "—" {
				continue
			}
			label := "Fix: "
			if len(g.fixes) > 1 {
				label = "Fix for " + strings.Join(fx.eps, ", ") + ": "
			}
			para(label, fx.rec, false)
		}
		if verbose {
			for _, ev := range g.evidence {
				para("", "Evidence: "+ev, true)
			}
		}
	}
	writeGaps(w, r, c)
	if verbose {
		writeProbes(w, r, c)
	}
}

func writeGaps(w io.Writer, r *model.ScanResult, c palette) {
	if len(r.Gaps) == 0 {
		return
	}
	fmt.Fprintf(w, "\n  %s\n", c.bold("NOT CHECKED"))
	for _, g := range r.Gaps {
		for i, line := range wrapText(clean(g), textWidth-4) {
			prefix := "  - "
			if i > 0 {
				prefix = "    "
			}
			fmt.Fprintln(w, prefix+line)
		}
	}
}

func writeProbes(w io.Writer, r *model.ScanResult, c palette) {
	section := func(title string, probes []model.Probe) {
		if len(probes) == 0 {
			return
		}
		fmt.Fprintf(w, "\n  %s\n", c.bold("PROBES "+title))
		for _, p := range probes {
			state := c.green("ok")
			switch {
			case p.Error:
				state = c.yellow("gap")
			case !p.OK:
				state = c.dim("no")
			}
			head := fmt.Sprintf("    %-7s %s  ", p.ID, state)
			text := fmt.Sprintf("%s: offered %s → %s (%d ms)", clean(p.Name), clean(p.Offered), clean(p.Result), p.DurationMS)
			for i, line := range wrapText(text, textWidth-16) {
				if i == 0 {
					fmt.Fprintln(w, head+line)
				} else {
					fmt.Fprintln(w, strings.Repeat(" ", 16)+line)
				}
			}
		}
	}
	section("DNS", r.DNS.Probes)
	for _, e := range r.Endpoints {
		section(e.Key(), e.Probes)
	}
}

func writeTextSummary(w io.Writer, results []*model.ScanResult, c palette) {
	fmt.Fprintf(w, "\n%s\n", c.bold("SUMMARY"))
	rows := [][]string{{c.dim("TARGET"), c.dim("GRADE"), c.dim("QUANTUM-SAFE"), c.dim("STATUS")}}
	for _, r := range results {
		g, qs := "-", "-"
		if r.Grade != "" {
			g = c.grade(effectiveGrade(r))
		}
		if r.Summary != nil && r.Summary.Endpoints > 0 {
			qs = fmt.Sprintf("%d of %d endpoints", r.Summary.QuantumSafe, r.Summary.Endpoints)
		}
		rows = append(rows, []string{clean(r.Target), g, qs, r.Status})
	}
	table(w, "  ", rows)
}
