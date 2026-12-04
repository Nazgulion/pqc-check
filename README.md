<p align="center">
  <img src="assets/icon.svg" width="112" height="112" alt="pqc-check logo: a shield with a lattice pattern and a check mark">
</p>

<h1 align="center">pqc-check</h1>

Test a domain's readiness for post-quantum cryptography (PQC) from the command line. You get an A–F grade, a table of endpoints, and a fix for every finding.

`pqc-check` is a single static binary with no dependencies. It does not use the system's OpenSSL, so it can test ML-KEM even on machines whose OpenSSL is too old to offer it.

```
$ pqc-check example.com
example.com
  Grade C  Quantum-safe key exchange missing or not used
  1 reachable endpoint(s): 0 quantum-safe, 1 need a config change, 0 need an upgrade
  ...
  ENDPOINT          SERVICE  TLS  QUANTUM-SAFE  KEY EXCHANGE  CERT / HOST KEY  SERVER  GRADE
  192.0.2.10:443    HTTPS    1.3  yes           X25519        ECDSA P-256      nginx   C

  FINDINGS
  MEDIUM    PQC supported but not preferred
            Affects: 192.0.2.10:443
            The server supports quantum-safe key exchange, but when a browser offers both it
            picks X25519, so visitors don't get the protection.
            Fix: Put the hybrid group first: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
            (the order matters).
```

The checks are read-only: the tool connects, reads the TLS or SSH handshake and disconnects. **Only scan systems you own or are authorized to test.**

## Install

Download the archive for your platform from the [releases page](https://github.com/Nazgulion/pqc-check/releases), together with `SHA256SUMS`.

| Platform | Archive |
|---|---|
| Linux x86-64 / ARM64 | `pqc-check_<version>_linux_amd64.tar.gz` / `_linux_arm64.tar.gz` |
| macOS Intel / Apple silicon | `pqc-check_<version>_darwin_amd64.tar.gz` / `_darwin_arm64.tar.gz` |
| Windows x86-64 / ARM64 | `pqc-check_<version>_windows_amd64.zip` / `_windows_arm64.zip` |

Verify the download, unpack it and put the binary on your `PATH`:

```sh
sha256sum --ignore-missing -c SHA256SUMS          # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
tar -xzf pqc-check_1.1.0_linux_amd64.tar.gz
sudo install pqc-check_1.1.0_linux_amd64/pqc-check /usr/local/bin/
pqc-check --version
```

With Go 1.26 or later you can also build it yourself: `go install github.com/Nazgulion/pqc-check/cmd/pqc-check@latest`.

On Windows, check the hash with `Get-FileHash pqc-check_1.1.0_windows_amd64.zip` and compare it with the line in `SHA256SUMS`, then unzip and run `pqc-check.exe`.

**macOS:** the binaries are not signed or notarized, so Gatekeeper blocks a binary downloaded with a browser. After verifying the checksum, remove the quarantine flag: `xattr -d com.apple.quarantine pqc-check`. Archives downloaded with `curl` are not quarantined.

## Usage

```sh
pqc-check example.com                              # TLS 443, SSH 22, DNS and DNSSEC
pqc-check --extended example.com                   # also 8443, 465 (SMTPS), 993 (IMAPS), 995 (POP3S)
pqc-check -f md -o report.md example.com           # Markdown report to share
pqc-check -f json example.com > result.json        # machine-readable
pqc-check --sector finance example.com             # adds a stricter 2030-deadline grade
pqc-check https://example.com:8443/login           # a URL's port becomes the TLS port to test
pqc-check --tls-ports 8443 --ssh-port 2222 10.0.0.5  # internal hosts and IP addresses work too
pqc-check -i targets.txt                           # one target per line; # starts a comment
```

Run `pqc-check --help` for every option. Highlights:

| Option | Meaning |
|---|---|
| `-f, --format` | `text` (default), `json` or `md` |
| `-o, --output FILE` | write the report to a file |
| `-e, --extended` | add mail and alternate HTTPS ports |
| `--tls-ports LIST` | e.g. `443,8443`, or `none` |
| `--ssh-port N` / `--no-ssh` | SSH port (default 22) or skip SSH |
| `--no-dnssec`, `--dns 9.9.9.9` | skip DNSSEC, or choose the resolver for it |
| `--sector NAME` | government, finance, health or energy add a sector grade in which Medium counts as High |
| `--fail-under GRADE` | exit with status 1 if any grade is worse than GRADE |
| `-t, --timeout` | time limit per target (default 90s) |
| `-v, --verbose` | evidence and every raw probe result |
| `-q`, `--no-color` | no progress messages; no colors (`NO_COLOR` works too) |

**Output formats**
- **Text** streams one report per target, colored when the output is a terminal.
- **JSON** is one object for one target and an array for several. It holds the grade, summary, endpoints with every probe, and findings with severity, evidence and fix.
- **Markdown** is a single document. It adds a summary table when there are several targets, and puts evidence in collapsible sections.

**Exit status**

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | at least one grade is worse than `--fail-under` |
| 2 | invalid usage |
| 3 | a target could not be scanned (DNS failure, or nothing reachable) |
| 130 | interrupted |

### In CI

Fail a pipeline when a domain falls below grade B:

```yaml
# GitHub Actions
- name: PQC readiness
  run: |
    curl -sSfLO https://github.com/Nazgulion/pqc-check/releases/download/v1.1.0/pqc-check_1.1.0_linux_amd64.tar.gz
    curl -sSfLO https://github.com/Nazgulion/pqc-check/releases/download/v1.1.0/SHA256SUMS
    sha256sum --ignore-missing -c SHA256SUMS
    tar -xzf pqc-check_1.1.0_linux_amd64.tar.gz
    ./pqc-check_1.1.0_linux_amd64/pqc-check -q -f md -o pqc-report.md --fail-under B example.com
```

## What it checks

| Probe | What |
|---|---|
| T1 | TLS versions 1.0–1.3 |
| T2 | hybrid ML-KEM key exchange: X25519MLKEM768 offered alone |
| T3 | whether the server prefers it when offered next to X25519, as browsers do |
| T4 | other hybrids: SecP256r1MLKEM768, SecP384r1MLKEM1024 (informational) |
| T5 | RSA key transport (no forward secrecy) |
| T6 | classical (ECDHE) key exchange over TLS 1.2 |
| T7 | leaf certificate key type and size |
| T8 | server software or CDN, for the fix advice |
| S1–S3 | SSH banner, quantum-safe key exchange (mlkem768x25519, sntrup761x25519), host key |
| D1–D2 | A/AAAA records (up to 8 addresses, each tested separately), DNSSEC algorithm of the host's zone |

DNSSEC is skipped for IP addresses and single-label names. SNI is not sent when the target is an IP address.

### Grades

Each reachable endpoint is graded from its findings. The domain grade is the worst endpoint grade.

| Grade | Meaning | Example findings |
|---|---|---|
| **A** | quantum-safe key exchange and nothing to fix | `TLS_PQC_KEX`, `SSH_PQC_KEX` (pass); classical certificate, CDN, RSA DNSSEC (info) |
| **B** | minor improvements | `CERT_RSA_2048`, `SSH_RSA_HOSTKEY_ONLY` (low) |
| **C** | quantum-safe key exchange missing or not preferred | `TLS_NO_PQC_KEX`, `TLS_PQC_NOT_PREFERRED`, `SSH_PQC_NOT_ENABLED`, `SSH_NO_PQC_KEX` (medium) |
| **D** | software too old for quantum-safe encryption | `TLS13_UNSUPPORTED`, `SSH_TOO_OLD_FOR_PQC` (high) |
| **F** | serious weaknesses to fix now | `TLS_RSA_KEX`, `TLS_LEGACY_VERSIONS`, `CERT_WEAK_RSA` (critical) |

A timeout or refused port is listed under "Not checked". It never counts as a pass or a fail. The same goes for a single probe that times out, or that fails on the tool's side (for example on a certificate type Go can't handle): it is never read as "not supported". Findings that depend on it are left out, and the `CHECKS_INCOMPLETE` info finding says which checks are missing. This is a readiness check, not a certification.

### Limits

- Behind a CDN, only the CDN edge is visible; the connection from the CDN to your origin is not tested.
- Public CAs don't issue post-quantum certificates yet, so a classical certificate is expected and only informational.
- Some middleboxes drop the larger ClientHello that ML-KEM needs (about 1.2 KB more). The tool then reports a gap rather than "not supported".
- A scanned server can't make the tool buffer or compute without limit. SSH lines before the version line are capped at 1 KiB each and 16 KiB in total, and SSH packets at 64 KiB. TLS handshake messages are capped at 256 KiB and chains at 10 certificates. RSA keys over 8192 bits aren't verified, and chain verification stops after 5 seconds.

## Claude skill

Every archive also contains `skill/pqc-domain-check/SKILL.md`, and each release publishes it as `pqc-domain-check.SKILL.md`. It teaches Claude to run the same checks and write the same report. It prefers this binary when it is installed, and otherwise uses `openssl` 3.5+, `ssh-keyscan` and `dig`.

- **Claude Code:** copy it to `~/.claude/skills/pqc-domain-check/SKILL.md` (personal) or `.claude/skills/pqc-domain-check/SKILL.md` (one project). Then ask, for example, "check example.com for PQC readiness".
- **claude.ai:** zip the `pqc-domain-check` folder and upload it as a custom skill in Settings. This needs code execution with network access.

## Go packages

The scanner is also a Go library. The PQC Inspector web app uses it.

| Package | What it does |
|---|---|
| `scan` | Runs a scan of one target. |
| `target` | Validates a host name and resolves it, keeping only the addresses that may be contacted. |
| `netx` | The dialer every probe goes through: address policy at connect time, at most 3 connections per IP. |
| `score` | Turns probe results into findings and grades. |
| `model` | The result types, which marshal to the JSON that `--format json` prints. |

```go
host, err := target.NormalizeHost("example.com")
if err != nil { /* not a valid public host name */ }
rz, err := target.Resolve(ctx, nil, host, false) // public addresses only
if err != nil { /* no addresses, or none public */ }
s := scan.New(scan.Config{
	Dialer:     netx.NewDialer(false),
	ContactURL: "https://example.org/scanner", // shown to scanned servers
	Name:       "MyScanner", AppVersion: "1.0.0", // default: pqc-check's own identity
})
res := s.Run(ctx, scan.Request{Target: host, Resolution: rz}, func(e scan.Event) { /* progress */ })
fmt.Println(res.Grade)
```

The probe packages stay internal. Finding IDs are stable: new ones may be added, existing ones are never renamed.

## Building

Requires Go 1.26 or later.

```sh
make build        # bin/pqc-check
make test         # vet + unit tests (no network needed)
make lint         # staticcheck
make lab          # integration tests against Docker servers with known setups (needs Docker)
make lab-down     # stop the lab
make dist VERSION=1.0.0   # every platform's archive + SHA256SUMS into dist/
```

Binaries are built with `CGO_ENABLED=0`, so they are static and run on any Linux distribution without extra libraries. `scripts/dist.sh` builds the same archives as GoReleaser without needing it, and its archives are reproducible (fixed timestamps and ordering).

The `testlab/` directory runs nginx and OpenSSH containers with known configurations: hybrid preferred, hybrid not preferred, no hybrid (OpenSSL 1.1.1), RSA key transport, TLS 1.0, OpenSSH 10.0, and OpenSSH 8.6 with an RSA-only host key. `testlab/run.sh` checks the tool's verdict for each.

## Releasing

1. Tag a version: `git tag v1.0.0 && git push origin v1.0.0`.
2. `.github/workflows/release.yml` runs the tests and then GoReleaser. GoReleaser builds all six platforms and publishes a release with the archives, `SHA256SUMS` and the skill file.

Optional: sign the macOS binaries and get them notarized (needs an Apple Developer ID), sign the Windows binaries, and sign `SHA256SUMS` (for example with cosign or GPG).


## License

MIT, see [LICENSE](LICENSE). Releases include `THIRD_PARTY_LICENSES.txt` with the notices of the Go standard library and the modules compiled in (golang.org/x/crypto, x/net, x/sys, x/text and github.com/miekg/dns, all BSD-style).

## Background

On 2 December 2026, ONCD, NSA and CISA issued a [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) calling for expedited migration to post-quantum cryptography. Key exchange comes first: traffic recorded today can be decrypted once a capable quantum computer exists ("harvest now, decrypt later"). ML-KEM is standardized in NIST FIPS 203. X25519MLKEM768 combines it with X25519, so security never drops below today's level.
