package tlsprobe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"time"

	"github.com/Nazgulion/pqc-check/internal/model"
)

// Algorithm OIDs that Go's x509 package may not know.
var oidNames = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"1.3.101.113":             "Ed448",
	"1.2.840.113549.1.1.10":   "RSASSA-PSS",
}

// openSSLSigNames maps Go's signature algorithm names to the OpenSSL spelling
// people see in `openssl x509 -text`.
var openSSLSigNames = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA:       "md5WithRSAEncryption",
	x509.SHA1WithRSA:      "sha1WithRSAEncryption",
	x509.SHA256WithRSA:    "sha256WithRSAEncryption",
	x509.SHA384WithRSA:    "sha384WithRSAEncryption",
	x509.SHA512WithRSA:    "sha512WithRSAEncryption",
	x509.SHA256WithRSAPSS: "rsassaPss (SHA-256)",
	x509.SHA384WithRSAPSS: "rsassaPss (SHA-384)",
	x509.SHA512WithRSAPSS: "rsassaPss (SHA-512)",
	x509.ECDSAWithSHA1:    "ecdsa-with-SHA1",
	x509.ECDSAWithSHA256:  "ecdsa-with-SHA256",
	x509.ECDSAWithSHA384:  "ecdsa-with-SHA384",
	x509.ECDSAWithSHA512:  "ecdsa-with-SHA512",
	x509.PureEd25519:      "ED25519",
}

// describeChain converts certificates to the model, leaf first.
func describeChain(certs []*x509.Certificate) []model.Cert {
	out := make([]model.Cert, 0, len(certs))
	for _, c := range certs {
		out = append(out, describeCert(c))
	}
	return out
}

func describeCert(c *x509.Certificate) model.Cert {
	sum := sha256.Sum256(c.Raw)
	mc := model.Cert{
		Subject:   c.Subject.String(),
		Issuer:    c.Issuer.String(),
		NotBefore: c.NotBefore.UTC().Format(time.DateOnly),
		NotAfter:  c.NotAfter.UTC().Format(time.DateOnly),
		SHA256:    hex.EncodeToString(sum[:]),
	}
	mc.SANs = append(mc.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		mc.SANs = append(mc.SANs, ip.String())
	}
	if len(mc.SANs) > 50 {
		mc.SANs = append(mc.SANs[:50], "…")
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		mc.KeyType = "RSA"
		mc.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		mc.KeyType = "ECDSA"
		mc.KeyBits = k.Curve.Params().BitSize
		mc.Curve = k.Curve.Params().Name
	case ed25519.PublicKey:
		mc.KeyType = "Ed25519"
		mc.KeyBits = 256
	default:
		mc.KeyType = "unknown"
		if oid, ok := spkiAlgorithmOID(c.RawSubjectPublicKeyInfo); ok {
			if n, ok := oidNames[oid]; ok {
				mc.KeyType = n
			} else {
				mc.KeyType = "OID " + oid
			}
		}
	}
	if n, ok := openSSLSigNames[c.SignatureAlgorithm]; ok {
		mc.SigAlg = n
	} else if oid, ok := certSigAlgOID(c.Raw); ok {
		if n, ok := oidNames[oid]; ok {
			mc.SigAlg = n
		} else {
			mc.SigAlg = "OID " + oid
		}
	} else {
		mc.SigAlg = c.SignatureAlgorithm.String()
	}
	return mc
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

func spkiAlgorithmOID(spki []byte) (string, bool) {
	var v struct {
		Algorithm algorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &v); err != nil {
		return "", false
	}
	return v.Algorithm.Algorithm.String(), true
}

func certSigAlgOID(der []byte) (string, bool) {
	var v struct {
		TBS       asn1.RawValue
		Algorithm algorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		return "", false
	}
	return v.Algorithm.Algorithm.String(), true
}

// parseDERChain parses raw certificates from a TLS ≤1.2 Certificate message.
func parseDERChain(ders [][]byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, d := range ders {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return out, err
		}
		out = append(out, c)
	}
	return out, nil
}

// verifyChain checks the chain against the system roots, for information
// only: the scanner never refuses a handshake because of trust.
func verifyChain(certs []*x509.Certificate, host string) (bool, string) {
	if len(certs) == 0 {
		return false, "no certificate"
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}
