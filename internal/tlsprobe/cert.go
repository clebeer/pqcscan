package tlsprobe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"

	"pqcscan/internal/model"
)

// OIDs de algoritmos pós-quânticos que a biblioteca padrão pode não nomear.
var pqOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

func oidName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if n, ok := pqOIDs[s]; ok {
		return n
	}
	if len(oid) == 9 && s[:len("2.16.840.1.101.3.4.3.")] == "2.16.840.1.101.3.4.3." && oid[8] >= 20 && oid[8] <= 31 {
		return "SLH-DSA"
	}
	return "OID " + s
}

// certs obtém a cadeia apresentada pelo servidor. A verificação de confiança
// fica desligada de propósito: o objetivo é inventariar, não autenticar.
func (p *prober) certs(top uint16, legacy, groups []uint16) []model.CertInfo {
	var chain []*x509.Certificate
	if c, err := p.conn(); err == nil {
		tc := tls.Client(c, &tls.Config{ServerName: p.sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
		if tc.HandshakeContext(p.ctx) == nil {
			chain = tc.ConnectionState().PeerCertificates
		}
		c.Close()
	}
	if len(chain) == 0 && top <= VersionTLS12 {
		// A biblioteca padrão não negociou (suites ou versão não suportadas):
		// em TLS <= 1.2 o certificado trafega em claro e pode ser lido direto.
		if f, err := p.flight(top, legacy, groups); err == nil {
			for _, der := range f.Certs {
				if cert, err := x509.ParseCertificate(der); err == nil {
					chain = append(chain, cert)
				}
			}
		}
	}
	out := make([]model.CertInfo, 0, len(chain))
	for _, c := range chain {
		out = append(out, certInfo(c))
	}
	return out
}

func certInfo(c *x509.Certificate) model.CertInfo {
	sum := sha256.Sum256(c.Raw)
	info := model.CertInfo{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		SigAlg: c.SignatureAlgorithm.String(), KeyAlg: c.PublicKeyAlgorithm.String(),
		SHA256: hex.EncodeToString(sum[:]),
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		info.KeyBits = k.Curve.Params().BitSize
	case ed25519.PublicKey:
		info.KeyBits = 256
	}
	if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		var spki struct {
			Alg pkix.AlgorithmIdentifier
			Key asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
			info.KeyAlg = oidName(spki.Alg.Algorithm)
		}
	}
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		var outer struct {
			TBS asn1.RawValue
			Alg pkix.AlgorithmIdentifier
			Sig asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.Raw, &outer); err == nil {
			info.SigAlg = oidName(outer.Alg.Algorithm)
		}
	}
	return info
}
