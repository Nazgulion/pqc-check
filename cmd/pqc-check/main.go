// Command pqc-check tests whether a domain or server is ready for
// post-quantum cryptography (PQC) and prints a graded report with evidence
// and fixes.
//
// It only does what any client does: it connects, reads the TLS or SSH
// handshake and disconnects. No payloads, no authentication attempts, no
// port scanning.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
	"github.com/Nazgulion/pqc-check/internal/netx"
	"github.com/Nazgulion/pqc-check/internal/scan"
	"github.com/Nazgulion/pqc-check/internal/score"
	"github.com/Nazgulion/pqc-check/internal/target"
)

// Exit statuses, documented in --help and the README.
const (
	exitOK          = 0
	exitBelowGrade  = 1 // a grade is worse than --fail-under
	exitUsage       = 2
	exitScanFailed  = 3 // a target could not be scanned at all
	exitInterrupted = 130
)

const usageText = `pqc-check: test a domain's readiness for post-quantum cryptography

Usage:
  pqc-check [options] <domain | IP | URL> [more targets...]
  pqc-check [options] -i targets.txt

Examples:
  pqc-check example.com
  pqc-check --extended -f md -o report.md example.com
  pqc-check --fail-under B example.com      exit status 1 if the grade is C or worse
  pqc-check --tls-ports 8443 --ssh-port 2222 10.0.0.5

What it checks (read-only: it connects, reads the handshake and disconnects):
  TLS  port 443 (with --extended also 8443, 465, 993, 995): hybrid post-quantum
       key exchange (X25519MLKEM768) and whether it is preferred, TLS versions,
       RSA key transport, the certificate's key
  SSH  port 22: quantum-safe key exchange (mlkem768x25519, sntrup761x25519),
       host key type and size
  DNS  A/AAAA records and the DNSSEC signing algorithm

Options:
  -f, --format FORMAT      text, json or md (Markdown report); default text
  -o, --output FILE        write the report to FILE instead of standard output
  -e, --extended           also check mail and alternate HTTPS ports
      --tls-ports LIST     TLS ports to check, e.g. 443,8443, or "none"
      --ssh-port N         SSH port (default 22; 0 skips SSH)
      --no-ssh             skip SSH
      --no-dnssec          skip the DNSSEC lookup
      --dns LIST           DNS servers for the DNSSEC lookup, e.g. 9.9.9.9
                           (default: the system's, then 1.1.1.1 and 8.8.8.8)
      --sector NAME        government, finance, health, energy or other; the first
                           four add a stricter 2030-deadline grade
      --fail-under GRADE   exit with status 1 if a grade is worse than GRADE (A-F);
                           uses the sector grade when --sector is set
  -i, --targets-file FILE  read targets from FILE, one per line ("-" = stdin)
  -t, --timeout DURATION   time limit per target (default 90s)
      --contact URL        contact URL sent in the User-Agent and SSH banner
  -v, --verbose            show evidence and every raw probe result
  -q, --quiet              no progress messages
      --no-color           no colors (the NO_COLOR environment variable also works)
      --version            print the version and exit
  -h, --help               show this help

Exit status:
  0  success
  1  at least one grade is worse than --fail-under
  2  invalid usage
  3  a target could not be scanned (DNS failure, or nothing reachable)

Only scan systems you own or are authorized to test.
`

type options struct {
	format, output, tlsPorts, dns, sector, failUnder, contact, targetsFile string
	extended, noSSH, noDNSSEC, verbose, quiet, noColor, version            bool
	sshPort                                                                int
	timeout                                                                time.Duration

	tlsPortList []uint16 // parsed --tls-ports: nil = defaults, empty = none
	dnsServers  []string // parsed --dns, as host:port
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func newFlagSet(o *options) *flag.FlagSet {
	fs := flag.NewFlagSet("pqc-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors and help are printed by run
	str := func(p *string, def string, names ...string) {
		for _, n := range names {
			fs.StringVar(p, n, def, "")
		}
	}
	boolean := func(p *bool, names ...string) {
		for _, n := range names {
			fs.BoolVar(p, n, false, "")
		}
	}
	str(&o.format, "text", "f", "format")
	str(&o.output, "", "o", "output")
	boolean(&o.extended, "e", "extended")
	str(&o.tlsPorts, "", "tls-ports")
	fs.IntVar(&o.sshPort, "ssh-port", 22, "")
	boolean(&o.noSSH, "no-ssh")
	boolean(&o.noDNSSEC, "no-dnssec")
	str(&o.dns, "", "dns")
	str(&o.sector, "", "sector")
	str(&o.failUnder, "", "fail-under")
	str(&o.targetsFile, "", "i", "targets-file")
	fs.DurationVar(&o.timeout, "t", 90*time.Second, "")
	fs.DurationVar(&o.timeout, "timeout", 90*time.Second, "")
	str(&o.contact, "", "contact")
	boolean(&o.verbose, "v", "verbose")
	boolean(&o.quiet, "q", "quiet")
	boolean(&o.noColor, "no-color")
	boolean(&o.version, "version")
	return fs
}

// permute moves flags in front of positional arguments, so that
// "pqc-check example.com --format json" works as people expect.
func permute(fs *flag.FlagSet, args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue // unknown: Parse reports it
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(append(flags, "--"), pos...)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o options
	fs := newFlagSet(&o)
	if err := fs.Parse(permute(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usageText)
			return exitOK
		}
		return usageError(stderr, err.Error())
	}
	if o.version {
		fmt.Fprintf(stdout, "pqc-check %s (%s, %s/%s)\n", scan.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK
	}
	if err := o.validate(); err != nil {
		return usageError(stderr, err.Error())
	}

	raw := fs.Args()
	if o.targetsFile != "" {
		lines, err := readTargets(o.targetsFile, stdin)
		if err != nil {
			return usageError(stderr, err.Error())
		}
		raw = append(raw, lines...)
	}
	if len(raw) == 0 {
		return usageError(stderr, "no target given, e.g. pqc-check example.com")
	}
	var targets []target.CLITarget
	for _, s := range raw {
		t, err := target.ParseCLI(s)
		if err != nil {
			return usageError(stderr, fmt.Sprintf("%q: %v", s, err))
		}
		targets = append(targets, t)
	}

	out, outTTY := stdout, isTerminal(stdout)
	if o.output != "" && o.output != "-" {
		f, err := os.Create(o.output)
		if err != nil {
			fmt.Fprintln(stderr, "pqc-check:", err)
			return exitUsage
		}
		defer f.Close()
		out, outTTY = f, false
	}
	colors := palette{on: o.format == "text" && outTTY && !o.noColor && os.Getenv("NO_COLOR") == "" && enableVT(out)}
	prog := newProgress(stderr, !o.quiet, isTerminal(stderr) && enableVT(stderr))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var results []*model.ScanResult
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		prog.begin(t.Host)
		res := scanOne(ctx, &o, t, prog.event)
		prog.end()
		if o.format == "text" {
			if len(results) > 0 {
				fmt.Fprintln(out)
			}
			writeText(out, res, colors, o.verbose)
		}
		results = append(results, res)
	}

	switch o.format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if len(results) == 1 {
			_ = enc.Encode(results[0])
		} else {
			_ = enc.Encode(results)
		}
	case "md":
		writeMarkdown(out, results, o.verbose)
	default:
		if len(results) > 1 {
			writeTextSummary(out, results, colors)
		}
	}
	if out != stdout && !o.quiet {
		fmt.Fprintf(stderr, "Report written to %s\n", o.output)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "pqc-check: interrupted")
		return exitInterrupted
	}
	return exitCode(&o, results)
}

func usageError(w io.Writer, msg string) int {
	fmt.Fprintf(w, "pqc-check: %s\nRun 'pqc-check --help' for usage.\n", msg)
	return exitUsage
}

func (o *options) validate() error {
	switch o.format {
	case "text", "json":
	case "md", "markdown":
		o.format = "md"
	default:
		return fmt.Errorf("unknown --format %q (use text, json or md)", o.format)
	}
	if o.sector != "" && !slices.Contains(score.Sectors, o.sector) {
		return fmt.Errorf("unknown --sector %q (use %s)", o.sector, strings.Join(score.Sectors, ", "))
	}
	if o.failUnder != "" {
		o.failUnder = strings.ToUpper(o.failUnder)
		if gradeRank(o.failUnder) < 0 {
			return errors.New("--fail-under must be a grade: A, B, C, D or F")
		}
	}
	if o.sshPort < 0 || o.sshPort > 65535 {
		return errors.New("--ssh-port must be a number from 0 to 65535")
	}
	if o.sshPort == 0 {
		o.noSSH = true
	}
	if o.timeout < 5*time.Second {
		return errors.New("--timeout must be at least 5s")
	}
	if o.tlsPorts != "" {
		if o.extended {
			return errors.New("--extended and --tls-ports can't be combined: list every port in --tls-ports")
		}
		o.tlsPortList = []uint16{}
		if o.tlsPorts != "none" {
			for _, s := range strings.Split(o.tlsPorts, ",") {
				p, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
				if err != nil || p == 0 {
					return fmt.Errorf("--tls-ports: invalid port %q", s)
				}
				if !slices.Contains(o.tlsPortList, uint16(p)) {
					o.tlsPortList = append(o.tlsPortList, uint16(p))
				}
			}
		}
		if len(o.tlsPortList) == 0 && o.noSSH {
			return errors.New("nothing to check: no TLS ports and SSH is off")
		}
	}
	if o.dns != "" {
		for _, s := range strings.Split(o.dns, ",") {
			s = strings.TrimSpace(s)
			hp := s
			if _, _, err := net.SplitHostPort(s); err != nil {
				hp = net.JoinHostPort(strings.Trim(s, "[]"), "53")
			}
			h, _, _ := net.SplitHostPort(hp)
			if _, err := netip.ParseAddr(h); err != nil {
				return fmt.Errorf("--dns: %q is not an IP address", s)
			}
			o.dnsServers = append(o.dnsServers, hp)
		}
	}
	if o.contact != "" {
		if len(o.contact) > 200 || strings.IndexFunc(o.contact, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
			return errors.New("--contact must be a URL without spaces, at most 200 characters")
		}
	}
	return nil
}

// readTargets reads one target per line; blank lines and # comments are skipped.
func readTargets(path string, stdin io.Reader) ([]string, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// scanOne resolves and scans a single target. Private and internal
// addresses are allowed: the tool runs on the user's own machine.
func scanOne(ctx context.Context, o *options, t target.CLITarget, emit func(scan.Event)) *model.ScanResult {
	cfg := scan.Config{
		Dialer:          netx.NewDialer(true),
		ScanTimeout:     o.timeout,
		ContactURL:      o.contact,
		DNSServers:      o.dnsServers,
		FetchSSHHostKey: true,
		SkipDNSSEC:      o.noDNSSEC || t.IsIP() || !strings.Contains(t.Host, "."),
		DisableSSH:      o.noSSH,
	}
	if o.sshPort != 22 && o.sshPort > 0 {
		cfg.SSHPortOverride = uint16(o.sshPort)
	}
	switch {
	case o.tlsPortList != nil:
		cfg.TLSPortsOverride = o.tlsPortList
	case t.Port != 0:
		cfg.TLSPortsOverride = []uint16{t.Port} // from a URL or host:port
	}

	var rz *target.Resolution
	var err error
	if t.IsIP() {
		rz, err = target.Screen(t.Host, []netip.Addr{t.IP}, true)
	} else {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		rz, err = target.Resolve(rctx, nil, t.Host, true)
		cancel()
	}
	if err != nil {
		now := time.Now().UTC()
		return &model.ScanResult{
			Target: t.Host, Sector: o.sector, Ports: "standard", StartedAt: &now, FinishedAt: &now,
			Status: model.StatusFailed, Error: err.Error(), Scanner: "pqc-check " + scan.Version,
			Endpoints: []model.Endpoint{}, Findings: []model.Finding{}, Gaps: []string{},
		}
	}
	return scan.New(cfg).Run(ctx, scan.Request{Target: t.Host, Sector: o.sector, Extended: o.extended, Resolution: rz}, emit)
}

// gradeRank orders grades from best (A = 0) to worst (F = 4); -1 if invalid.
func gradeRank(g string) int {
	switch g {
	case "A":
		return 0
	case "B":
		return 1
	case "C":
		return 2
	case "D":
		return 3
	case "F":
		return 4
	}
	return -1
}

// effectiveGrade is the sector grade when one applies, else the grade.
func effectiveGrade(r *model.ScanResult) string {
	if r.Summary != nil && r.Summary.SectorGrade != "" {
		return r.Summary.SectorGrade
	}
	return r.Grade
}

func exitCode(o *options, results []*model.ScanResult) int {
	below, failed := false, false
	for _, r := range results {
		if r.Status == model.StatusFailed || r.Grade == "" {
			failed = true
			continue
		}
		if o.failUnder != "" && gradeRank(effectiveGrade(r)) > gradeRank(o.failUnder) {
			below = true
		}
	}
	switch {
	case below:
		return exitBelowGrade
	case failed:
		return exitScanFailed
	}
	return exitOK
}
