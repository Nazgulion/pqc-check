package score

// Fix recommendations mapped from the server fingerprint (§3.1).
//
// Version numbers were checked against release notes on 2026-12-03:
//   - OpenSSL 3.5.0 (Apr 2025): first release with ML-KEM; X25519MLKEM768 is
//     in the default groups and key shares.
//   - nginx: any value other than `auto` goes to SSL_CTX_set1_curves_list;
//     `auto` keeps OpenSSL's defaults (so OpenSSL 3.5 alone enables PQC).
//   - Apache httpd: `SSLOpenSSLConfCmd Groups` (Curves is a synonym); an
//     "EC PARAMETERS" block in the certificate file pins a single curve.
//   - Go 1.24 (Feb 2025): X25519MLKEM768 on by default; Go 1.26 adds
//     SecP256r1MLKEM768 and SecP384r1MLKEM1024.
//   - OpenSSH 9.0: sntrup761x25519 default; 9.9: mlkem768x25519-sha256 added;
//     10.0 (Apr 2025): mlkem768x25519-sha256 default.
//   - Dropbear 2025.87: sntrup761x25519-sha512 and mlkem768x25519-sha256.
//   - Windows Server 2025 + KB5099536 (Jul 2026): hybrid ML-KEM in Schannel
//     TLS 1.3, off by default (source: Microsoft KB and Tech Community FAQ).
// Re-check before each release; these strings are user-facing advice.

func recNoPQC(platform, vendor string) string {
	switch platform {
	case "nginx":
		return "Build or upgrade nginx against OpenSSL ≥ 3.5, then set the groups: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (with OpenSSL 3.5 the default `ssl_ecdh_curve auto` already includes the hybrid)."
	case "apache":
		return "Upgrade to an Apache httpd build linked against OpenSSL ≥ 3.5, then set `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`. Make sure the certificate file has no \"EC PARAMETERS\" block, which pins a single curve."
	case "go":
		return "Go ≥ 1.24 enables X25519MLKEM768 by default: rebuild the service with a current Go release and don't restrict tls.Config.CurvePreferences."
	case "cdn":
		return "This endpoint is served by " + orDefault(vendor, "a CDN") + ". Enable post-quantum (hybrid ML-KEM) key exchange in the CDN's TLS settings, or ask the provider. Check the origin connection separately."
	case "iis":
		return "Windows Server 2025 with the July 2026 update (KB5099536) supports hybrid ML-KEM in TLS 1.3 but leaves it off: enable it with `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` and check Group Policy doesn't override it. Older Windows Server releases have no support: put a PQC-capable reverse proxy or CDN in front."
	case "mail":
		return "Upgrade the mail server" + forVendor(vendor) + " to a build linked against OpenSSL ≥ 3.5, and make sure its TLS group/curve settings don't exclude X25519MLKEM768."
	}
	return "Upgrade your TLS library to a version supporting ML-KEM hybrid key exchange (for example OpenSSL ≥ 3.5 or Go ≥ 1.24) and enable X25519MLKEM768."
}

func recTLS13(platform, vendor string) string {
	base := "Upgrade the TLS stack and enable TLS 1.3. "
	switch platform {
	case "nginx":
		return base + "With nginx: `ssl_protocols TLSv1.2 TLSv1.3;` on a build linked against OpenSSL ≥ 3.5, which also brings quantum-safe key exchange."
	case "apache":
		return base + "With Apache httpd: `SSLProtocol -all +TLSv1.2 +TLSv1.3` on a build linked against OpenSSL ≥ 3.5, which also brings quantum-safe key exchange."
	case "iis":
		return base + "On Windows, TLS 1.3 requires Windows Server 2022 or later; Windows Server 2025 (with KB5099536) adds hybrid ML-KEM."
	case "cdn":
		return base + "Enable TLS 1.3 in the " + orDefault(vendor, "CDN") + " settings."
	case "go":
		return base + "Go supports TLS 1.3 by default: check tls.Config.MaxVersion isn't capped at TLS 1.2."
	case "mail":
		return base + "Upgrade the mail server" + forVendor(vendor) + " and its OpenSSL (≥ 3.5 also brings quantum-safe key exchange)."
	}
	return base + "OpenSSL ≥ 3.5 provides TLS 1.3 together with quantum-safe key exchange."
}

func recPreference(platform string) string {
	switch platform {
	case "nginx":
		return "Put the hybrid group first: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (the order matters)."
	case "apache":
		return "Put the hybrid group first: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`."
	case "iis":
		return "Move the hybrid group to the top: `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0`."
	case "go":
		return "Leave tls.Config.CurvePreferences unset (Go's default order prefers the hybrid)."
	}
	return "Put the hybrid group (X25519MLKEM768) first in the server's key-exchange group preference order."
}

func recRSAKex(platform string) string {
	switch platform {
	case "nginx":
		return "Disable TLS_RSA_* suites and allow only ECDHE suites, e.g. `ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;`."
	case "apache":
		return "Disable TLS_RSA_* suites and allow only ECDHE suites, e.g. `SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20`."
	case "iis":
		return "Disable the TLS_RSA_* cipher suites (Group Policy \"SSL Cipher Suite Order\" or `Disable-TlsCipherSuite`) and keep only ECDHE suites."
	}
	return "Disable TLS_RSA_* cipher suites; allow only ECDHE suites."
}

func recLegacy(platform string) string {
	switch platform {
	case "nginx":
		return "Disable TLS 1.0/1.1: `ssl_protocols TLSv1.2 TLSv1.3;`."
	case "apache":
		return "Disable TLS 1.0/1.1: `SSLProtocol -all +TLSv1.2 +TLSv1.3`."
	case "iis":
		return "Disable TLS 1.0/1.1 in the Schannel registry settings (or with Group Policy)."
	case "cdn":
		return "Set the minimum TLS version to 1.2 in the CDN settings."
	}
	return "Disable TLS 1.0/1.1; allow TLS 1.2 and 1.3 only."
}

func forVendor(v string) string {
	if v == "" {
		return ""
	}
	return " (" + v + ")"
}
