---
name: pqc-domain-check
description: Checks whether a domain or server is ready for post-quantum cryptography (PQC) and grades it A to F with evidence and fixes. Tests hybrid ML-KEM key exchange in TLS (X25519MLKEM768) and whether it is preferred, legacy TLS 1.0/1.1, RSA key transport, certificate keys, quantum-safe SSH key exchange (mlkem768x25519, sntrup761x25519) and the DNSSEC algorithm. Use when asked to test, scan, audit or report on a domain's post-quantum, quantum-safe or PQC readiness or compliance, "harvest now, decrypt later" exposure, or ML-KEM support. Needs network access and a shell.
---

# PQC domain check

Grade a domain's public endpoints for post-quantum readiness from the outside, using ordinary client handshakes. The result is a report with an A–F grade, a per-endpoint table, and findings that each carry evidence and a fix.

This is a readiness check against the rubric in section 4, not a formal certification. Say so in the report.

## 1. Before connecting

- **Authorization.** Only scan systems the user owns or is authorized to test. If that is unclear, ask before you connect.
- **Read-only.** Open a connection, read the handshake, close. No port scanning, no login attempts, no exploits.
- **Ports.** TLS 443 always. Add 8443, 465, 993 and 995 only when the user asks for mail or alternate ports. SSH 22. Check other ports only when the user names them.
- **Scope.** At most 8 IP addresses per domain, a few connections at a time. Test every address separately: CDNs and load balancers often differ per address.

## 2. Choose a method

**Fast path.** If `pqc-check --version` works (releases: https://github.com/Nazgulion/pqc-check/releases), run `pqc-check --format json <domain>` and add `--extended` for mail ports or `--sector finance` (government, health, energy) when relevant. The JSON contains the grade, endpoints and findings with evidence and fixes. Go straight to section 6. Exit status 3 means nothing could be scanned. `--format md -o report.md` writes a shareable report.

**Manual path.** Needs `openssl`, `ssh-keyscan`, `dig` and `curl`. Check the OpenSSL version first:

```sh
openssl list -kem-algorithms 2>/dev/null | grep -i X25519MLKEM768
```

No output means this OpenSSL cannot offer ML-KEM (anything before 3.5, any LibreSSL, including macOS's default `openssl`). Never conclude "no PQC" from such a client. Use one of these instead:

- **Docker:** run every command below inside `docker run --rm alpine:3.22 sh -c 'apk add -q --no-cache openssl openssh-client-default bind-tools curl binutils >/dev/null 2>&1; <commands>'`. Alpine 3.22 ships OpenSSL 3.5.
- **macOS:** `brew install openssl@3` and call `$(brew --prefix openssl@3)/bin/openssl`.

`timeout` (GNU coreutils) stops hung connections. Drop it if it is missing, as on stock macOS.

## 3. Probes (manual path)

```sh
HOST=example.com
dig +short A "$HOST"; dig +short AAAA "$HOST"   # test each address (max 8); IPv6 only with IPv6 connectivity
IP=192.0.2.10        # repeat the probes per address; IPv6 as IP='[2001:db8::1]'
PORT=443             # repeat per TLS port
tls() { echo | timeout 15 openssl s_client -connect "$IP:$PORT" -servername "$HOST" "$@" 2>&1; }
cipher() { grep -m1 -oE 'Cipher is .*' || echo 'connection failed'; }

# T1 versions: a cipher name means that version is supported; (NONE) means it is not
for v in tls1 tls1_1 tls1_2 tls1_3; do echo "$v $(tls -$v -cipher 'DEFAULT:@SECLEVEL=0' | cipher)"; done
# T2 hybrid supported? "X25519MLKEM768" = yes; "<NULL>" or no line = no
tls -tls1_3 -groups X25519MLKEM768 | grep -m1 '^Negotiated TLS1.3 group'
# T3 hybrid preferred? Browser-like offer: OpenSSL 3.5 sends hybrid + X25519 key shares by default
tls -tls1_3 | grep -m1 -E '^Negotiated TLS1.3 group|^(Server|Peer) Temp Key'
# T4 other hybrids (informational)
for g in SecP256r1MLKEM768 SecP384r1MLKEM1024; do echo "$g $(tls -tls1_3 -groups $g | grep -m1 '^Negotiated TLS1.3 group')"; done
# T5 RSA key transport: a cipher name means accepted (critical); (NONE) means rejected
tls -tls1_2 -cipher 'kRSA:@SECLEVEL=0' | cipher
# T7 leaf certificate: key type and size, signature algorithm
tls | openssl x509 -noout -text | grep -E 'Public Key Algorithm|Public-Key:|NIST CURVE|Signature Algorithm' | sort -u
# T8 server software (HTTPS ports; on mail ports read the greeting at the end of the tls output)
curl -sI --max-time 10 --resolve "$HOST:$PORT:$IP" "https://$HOST:$PORT/" | grep -iE '^(server|via|cf-ray|x-amz-cf-id|x-served-by|x-azure-ref|x-vercel-id|x-nf-request-id):'
```

How to read them:
- **Unreachable port:** if every T1 line says "connection failed", record the port as closed (refused) or no response (timed out). That is a gap, not a finding.
- **T3:** `Negotiated TLS1.3 group: X25519MLKEM768` means the hybrid is preferred. `Peer Temp Key: X25519, 253 bits` while T2 succeeded means it is supported but not preferred. `<NULL>` means no TLS 1.3.
- **T8:** `cf-ray` = Cloudflare, `x-amz-cf-id` = CloudFront, `x-served-by` + Fastly = Fastly, `AkamaiGHost` = Akamai, `x-azure-ref` = Azure Front Door, `x-vercel-id` = Vercel, `x-nf-request-id` = Netlify. Otherwise use the `server` header (nginx, Apache, Microsoft-IIS, Caddy).

Two traps:
- **Reading the TLS version.** Each probe forces one exact version, so success or failure tells you whether that version is supported. Read success only from `Cipher is <name>` versus `Cipher is (NONE)`. Never read the version from "New, TLSv1.0, Cipher is …" (that is the cipher's minimum version) or from `Protocol :`, which shows the *attempted* version even when the handshake fails. In TLS 1.3 the `Cipher :` line of the session block may not appear at all.
- **ML-KEM makes the ClientHello about 1.2 KB larger.** If only T2/T3 time out while T1 works, report "the hybrid handshake timed out (possibly a middlebox or load balancer dropping large ClientHellos)" as a gap, not as "not supported".

**SSH** (port 22 per address; this only fetches host keys and never logs in):

```sh
ssh-keyscan -T 5 -p 22 $IP 2>/dev/null | grep -m1 '^#'           # banner, e.g. "# 192.0.2.10:22 SSH-2.0-OpenSSH_9.6p1"
ssh-keyscan -vv -T 5 -p 22 $IP 2>&1 | awk '/peer server KEXINIT proposal/{p=1} p&&/KEX algorithms|host key algorithms/{print} p&&/host key algorithms/{exit}'
ssh-keyscan -T 5 -t rsa -p 22 $IP 2>/dev/null | ssh-keygen -lf -   # RSA host key size, if it has one
```

Without OpenSSH, `(printf 'SSH-2.0-check\r\n'; sleep 2) | nc -w 5 $IP 22 | strings -n 8 | head -3` prints the banner and the KEX list. Quantum-safe KEX names are:
- `mlkem768x25519-sha256`
- `sntrup761x25519-sha512`
- `sntrup761x25519-sha512@openssh.com`
- `mlkem768nistp256-sha256`
- `mlkem1024nistp384-sha384`

**DNSSEC.** Use the zone that contains the host: walk up to the first name that owns an SOA record. `@1.1.1.1` avoids local resolvers that return SERVFAIL for DNSKEY queries.

```sh
n=$HOST; while [ "${n#*.}" != "$n" ]; do o=$(dig +noall +answer SOA "$n" @1.1.1.1 | awk '$4=="SOA"{print $1}'); [ "${o%.}" = "$n" ] && break; n=${n#*.}; done
echo "zone $n: $(dig +short DNSKEY "$n" @1.1.1.1 | awk '{print $3}' | sort -u | tr '\n' ' ')"   # algorithm numbers; none = unsigned
```

Algorithms 1, 5, 7, 8 and 10 are RSA. 13 and 14 are ECDSA. 15 and 16 are EdDSA.

## 4. Score

Grade each reachable endpoint from its findings. Unreachable endpoints get no grade.

| Finding ID | Severity | Condition | Fix type |
|---|---|---|---|
| `TLS_RSA_KEX` | critical | T5 accepted | config |
| `TLS_LEGACY_VERSIONS` | critical | TLS 1.0 or 1.1 supported | config |
| `CERT_WEAK_RSA` | critical | leaf RSA < 2048 bits | reissue |
| `TLS13_UNSUPPORTED` | high | no TLS 1.3 (so PQC is impossible) | upgrade |
| `SSH_TOO_OLD_FOR_PQC` | high | no PQC KEX, OpenSSH < 9.0 | upgrade |
| `TLS_NO_PQC_KEX` | medium | TLS 1.3 but T2 fails | upgrade (config if CDN) |
| `TLS_PQC_NOT_PREFERRED` | medium | T2 works, T3 picks a classical group | config |
| `SSH_PQC_NOT_ENABLED` | medium | no PQC KEX, OpenSSH ≥ 9.0 | config |
| `SSH_NO_PQC_KEX` | medium | no PQC KEX, other SSH software | upgrade |
| `CERT_RSA_2048` | low | leaf RSA 2048–3071 bits | reissue |
| `SSH_RSA_HOSTKEY_ONLY` | low | only `ssh-rsa`/`rsa-sha2-*` host key algorithms | config |
| `CERT_CLASSICAL` | info | leaf RSA ≥ 3072, ECDSA or EdDSA: expected, since public CAs don't issue PQC certificates yet | none |
| `CDN_EDGE_ONLY` | info | T8 shows a CDN; the origin is not visible from outside | none |
| `DNSSEC_RSA` | info | a DNSKEY algorithm is RSA (domain-level, no endpoint) | none |
| `TLS_PQC_KEX` | pass | T2 works and T3 picks the hybrid, no RSA key transport, no TLS 1.0/1.1 | – |
| `SSH_PQC_KEX` | pass | a PQC KEX is offered | – |

**Grades:**
- **A:** only pass or info findings.
- **B:** the worst finding is low.
- **C:** the worst is medium.
- **D:** the worst is high.
- **F:** any critical finding.

**Domain grade** is the worst endpoint grade (DNS findings count too). **Sector grade:** if the user names government, finance, health or energy (sectors facing a 2030 migration deadline), also give a grade that treats medium findings as high.

**Counters:**
- **Quantum-safe endpoints:** has a pass and nothing medium or worse.
- **Need upgrade / need config change:** the fix type of their medium-or-worse findings.

## 5. Fixes by platform

Versions checked against release notes on 2026-12-03. Recheck them if this file is old.

- **No hybrid / no TLS 1.3:**
  - **nginx or Apache:** needs OpenSSL ≥ 3.5 (first release with ML-KEM, Apr 2025). nginx with OpenSSL 3.5 enables it by default with `ssl_ecdh_curve auto`. Otherwise set `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`, with no "EC PARAMETERS" block in the certificate file.
  - **Go:** ≥ 1.24 has X25519MLKEM768 on by default (don't restrict `CurvePreferences`).
  - **Caddy:** a current release, built with a current Go.
  - **IIS/Schannel:** Windows Server 2025 with KB5099536 supports it but leaves it off: `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`. Older Windows needs a PQC-capable proxy or CDN in front.
  - **CDN:** enable post-quantum key exchange in the CDN's TLS settings, and check the origin connection separately.
  - **Mail servers:** a build linked against OpenSSL ≥ 3.5, with group settings that don't exclude X25519MLKEM768.
- **Not preferred:** put `X25519MLKEM768` first in the group list (nginx `ssl_ecdh_curve`, Apache `Groups`, Windows `-Position 0`).
- **RSA key transport:** allow only ECDHE suites, e.g. nginx `ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;`, Apache `SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20`.
- **TLS 1.0/1.1:** nginx `ssl_protocols TLSv1.2 TLSv1.3;`, Apache `SSLProtocol -all +TLSv1.2 +TLSv1.3`, CDN minimum version 1.2, Windows Schannel registry or Group Policy.
- **Certificates:** RSA-3072 or ECDSA at the next renewal. Plan for ML-DSA certificates once public CAs issue them.
- **SSH:**
  - **OpenSSH 10.0+:** `mlkem768x25519-sha256` is the default.
  - **OpenSSH 9.9:** adds `mlkem768x25519-sha256`. If it is missing, add it to `KexAlgorithms` and reload sshd.
  - **OpenSSH 9.0–9.8:** only have `sntrup761x25519-sha512@openssh.com` (on by default since 9.0).
  - **Before 9.0:** upgrade to ≥ 9.9.
  - **Dropbear:** ≥ 2025.87 enables both by default.
  - **RSA-only host key:** `ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''` plus a `HostKey` line.
- **DNSSEC with RSA:** no action yet. Watch IETF work on post-quantum DNSSEC.

## 6. Report

Lead with the answer, then the evidence. Keep the language plain: say "quantum-safe key exchange", not group names, in headings.

```markdown
# PQC readiness: example.com: Grade C
Quantum-safe key exchange missing or not used. 3 endpoints reachable: 1 quantum-safe, 1 needs a config change, 1 needs an upgrade.
DNS: 192.0.2.10, 2001:db8::10 · DNSSEC: ECDSA P-256 (13) · Scanned 2026-12-04 10:12 UTC

| Endpoint | Service | TLS max | Quantum-safe key exchange | Key exchange | Certificate / host key | Server | Grade |
|---|---|---|---|---|---|---|---|
| 192.0.2.10:443 | HTTPS | 1.3 | ✅ yes | X25519MLKEM768 | ECDSA P-256 | nginx | A |

## Findings (most severe first)
### Medium: PQC supported but not preferred (TLS_PQC_NOT_PREFERRED)
Affects: 192.0.2.11:443
Why it matters: browsers offering both get X25519, so recorded traffic stays exposed to future quantum decryption.
How to fix: put the hybrid group first: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
Evidence: T2 `-groups X25519MLKEM768` → `Negotiated TLS1.3 group: X25519MLKEM768`; T3 default offer → `Peer Temp Key: X25519, 253 bits`

## Not checked
- 192.0.2.10:22: no response (timed out)

Readiness check against the pqc-domain-check rubric; not a certification.
```

Every finding needs evidence: the exact command (or probe ID) and the line the server returned. List what could not be checked; never treat a timeout as a pass or a fail.

## Background

- **Why now:** on 2 December 2026, ONCD, NSA and CISA issued a joint statement calling for expedited upgrades to post-quantum cryptography: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities. The same day, NSA advised National Security Systems to transition immediately.
- **Why key exchange first:** traffic recorded today can be decrypted once a capable quantum computer exists ("harvest now, decrypt later"), while forged certificates only matter in real time.
- **Standards:** ML-KEM is standardized in NIST FIPS 203 (2024). X25519MLKEM768 (TLS codepoint 0x11EC) combines it with X25519, so security never drops below today's level.
