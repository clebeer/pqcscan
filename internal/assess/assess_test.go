package assess

import (
	"strings"
	"testing"
	"time"

	"pqcscan/internal/model"
)

func ids(a Assessment) map[string]int {
	m := map[string]int{}
	for _, f := range a.Findings {
		m[f.ID]++
	}
	return m
}

func tlsRes(mod func(*model.TLSResult)) model.ServiceResult {
	t := &model.TLSResult{
		Versions: []string{"TLS1.2", "TLS1.3"},
		Ciphers:  map[string][]string{"TLS1.3": {"TLS_AES_128_GCM_SHA256"}, "TLS1.2": {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
		Groups:   []string{"X25519MLKEM768", "x25519"},
		Certs:    []model.CertInfo{{KeyAlg: "RSA", KeyBits: 2048, SigAlg: "SHA256-RSA", NotAfter: time.Now().Add(time.Hour)}},
	}
	if mod != nil {
		mod(t)
	}
	return model.ServiceResult{Proto: "tls", TLS: t}
}

func TestTLSHybrid(t *testing.T) {
	a := Assess(tlsRes(nil))
	got := ids(a)
	if a.KexStatus != StatusHybrid || a.AuthStatus != StatusClassical {
		t.Fatalf("%+v", a)
	}
	if got["PQC-KEX-CLASSICAL-ALLOWED"] != 1 || got["PQC-AUTH-CLASSICAL"] != 1 || len(a.Findings) != 2 {
		t.Fatalf("%v", got)
	}
	if a.Findings[0].Severity != "medium" || a.Findings[1].Severity != "low" {
		t.Fatal("ordem de severidade")
	}
}

func TestTLSTable(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*model.TLSResult)
		kex  Status
		auth Status
		want []string
		not  []string
	}{
		{"só clássico", func(r *model.TLSResult) { r.Groups = []string{"x25519"} }, StatusVulnerable, StatusClassical, []string{"PQC-KEX-NONE"}, []string{"PQC-KEX-CLASSICAL-ALLOWED"}},
		{"sem grupos (RSA kex)", func(r *model.TLSResult) { r.Groups = nil }, StatusVulnerable, StatusClassical, []string{"PQC-KEX-NONE"}, nil},
		{"só híbrido", func(r *model.TLSResult) { r.Groups = []string{"X25519MLKEM768"} }, StatusHybrid, StatusClassical, nil, []string{"PQC-KEX-CLASSICAL-ALLOWED", "PQC-KEX-NONE"}},
		{"pqc puro", func(r *model.TLSResult) { r.Groups = []string{"MLKEM768", "X25519MLKEM768"} }, StatusPQC, StatusClassical, nil, []string{"PQC-KEX-NONE"}},
		{"tls legado", func(r *model.TLSResult) { r.Versions = []string{"TLS1.0", "TLS1.1", "TLS1.2"} }, StatusHybrid, StatusClassical, []string{"TLS-LEGACY-VERSION", "TLS-NO-13"}, nil},
		{"suite fraca", func(r *model.TLSResult) {
			r.Ciphers["TLS1.2"] = []string{"TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_AES_128_GCM_SHA256"}
		}, StatusHybrid, StatusClassical, []string{"CRYPTO-WEAK-ALGO"}, nil},
		{"rsa curta", func(r *model.TLSResult) { r.Certs[0].KeyBits = 1024 }, StatusHybrid, StatusClassical, []string{"CERT-RSA-SHORT"}, nil},
		{"sha1", func(r *model.TLSResult) { r.Certs[0].SigAlg = "SHA1-RSA" }, StatusHybrid, StatusClassical, []string{"CERT-WEAK-SIGNATURE"}, nil},
		{"expirado", func(r *model.TLSResult) { r.Certs[0].NotAfter = time.Now().Add(-time.Hour) }, StatusHybrid, StatusClassical, []string{"CERT-EXPIRED"}, nil},
		{"cert mldsa", func(r *model.TLSResult) {
			r.Certs[0] = model.CertInfo{KeyAlg: "ML-DSA-65", SigAlg: "ML-DSA-65", NotAfter: time.Now().Add(time.Hour)}
		}, StatusHybrid, StatusPQC, nil, []string{"PQC-AUTH-CLASSICAL"}},
		{"sem cert", func(r *model.TLSResult) { r.Certs = nil }, StatusHybrid, StatusNotAssessed, nil, []string{"PQC-AUTH-CLASSICAL"}},
	}
	for _, c := range cases {
		a := Assess(tlsRes(c.mod))
		got := ids(a)
		if a.KexStatus != c.kex || a.AuthStatus != c.auth {
			t.Errorf("%s: kex=%s auth=%s", c.name, a.KexStatus, a.AuthStatus)
		}
		for _, id := range c.want {
			if got[id] == 0 {
				t.Errorf("%s: faltou %s em %v", c.name, id, got)
			}
		}
		for _, id := range c.not {
			if got[id] != 0 {
				t.Errorf("%s: %s não deveria aparecer", c.name, id)
			}
		}
	}
	if n := ids(Assess(tlsRes(func(r *model.TLSResult) { r.Versions = []string{"TLS1.0", "TLS1.1"} })))["TLS-LEGACY-VERSION"]; n != 2 {
		t.Errorf("um achado por versão legada, veio %d", n)
	}
}

func TestSSH(t *testing.T) {
	r := model.ServiceResult{Proto: "ssh", SSH: &model.SSHResult{Banner: "SSH-2.0-x",
		Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, HostKeys: []string{"ssh-ed25519", "ssh-rsa"},
		Ciphers: []string{"aes128-cbc", "aes256-gcm@openssh.com"}, MACs: []string{"hmac-sha1"}}}
	a := Assess(r)
	got := ids(a)
	if a.KexStatus != StatusHybrid || a.AuthStatus != StatusClassical || got["CRYPTO-WEAK-ALGO"] != 1 || got["PQC-KEX-CLASSICAL-ALLOWED"] != 1 {
		t.Fatalf("%+v %v", a, got)
	}
	r.SSH.Kex = []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}
	if a := Assess(r); a.KexStatus != StatusVulnerable || ids(a)["PQC-KEX-NONE"] != 1 || a.Findings[0].ID != "PQC-KEX-NONE" {
		t.Fatalf("%+v", a)
	}
	r.SSH = &model.SSHResult{Banner: "SSH-1.5-velho"}
	if a := Assess(r); a.KexStatus != StatusNotAssessed || ids(a)["SSH-NO-KEXINIT"] != 1 {
		t.Fatalf("%+v", a)
	}
}

func TestErrorNotAssessed(t *testing.T) {
	for _, r := range []model.ServiceResult{{Error: "timeout"}, {}, {Error: "x", TLS: &model.TLSResult{Groups: []string{"x25519"}}}} {
		a := Assess(r)
		if a.KexStatus != StatusNotAssessed || a.AuthStatus != StatusNotAssessed || len(a.Findings) != 0 {
			t.Fatalf("%+v", a)
		}
	}
}

func TestIncompleteIsNotVulnerable(t *testing.T) {
	a := Assess(tlsRes(func(r *model.TLSResult) { r.Groups = []string{"x25519"}; r.Incomplete = true }))
	got := ids(a)
	if a.KexStatus != StatusNotAssessed || got["PQC-KEX-NONE"] != 0 || got["SCAN-INCOMPLETE"] != 1 {
		t.Fatalf("%s %v", a.KexStatus, got)
	}
	// um resultado positivo continua valendo mesmo em varredura incompleta
	a = Assess(tlsRes(func(r *model.TLSResult) { r.Incomplete = true }))
	if a.KexStatus != StatusHybrid || ids(a)["SCAN-INCOMPLETE"] != 1 {
		t.Fatalf("%s %v", a.KexStatus, ids(a))
	}
}

func TestCertChain(t *testing.T) {
	future := time.Now().Add(time.Hour)
	leafPQ := model.CertInfo{Subject: "CN=folha", Issuer: "CN=AC", KeyAlg: "ML-DSA-65", SigAlg: "ML-DSA-65", NotAfter: future}
	cases := []struct {
		name  string
		chain []model.CertInfo
		auth  Status
		want  []string
		not   []string
	}{
		{"folha PQC assinada por AC RSA", []model.CertInfo{{Subject: "CN=folha", Issuer: "CN=AC", KeyAlg: "ML-DSA-65", SigAlg: "SHA256-RSA", NotAfter: future}},
			StatusClassical, []string{"PQC-AUTH-CLASSICAL"}, nil},
		{"intermediária PQC assinada por raiz RSA", []model.CertInfo{leafPQ, {Subject: "CN=AC", Issuer: "CN=Raiz", KeyAlg: "ML-DSA-65", SigAlg: "SHA384-RSA", NotAfter: future}},
			StatusClassical, []string{"PQC-AUTH-CLASSICAL"}, nil},
		{"cadeia toda PQC", []model.CertInfo{leafPQ, {Subject: "CN=AC", Issuer: "CN=AC", KeyAlg: "ML-DSA-87", SigAlg: "ML-DSA-87", NotAfter: future}},
			StatusPQC, nil, []string{"PQC-AUTH-CLASSICAL", "CERT-UNKNOWN-ALGO"}},
		{"OID desconhecido", []model.CertInfo{{Subject: "CN=folha", Issuer: "CN=AC", KeyAlg: "OID 1.3.9999.3.6", SigAlg: "OID 1.3.9999.3.6", NotAfter: future}},
			StatusUnknown, []string{"CERT-UNKNOWN-ALGO"}, []string{"PQC-AUTH-CLASSICAL"}},
		{"sem cadeia", nil, StatusNotAssessed, []string{"CERT-NOT-COLLECTED"}, []string{"PQC-AUTH-CLASSICAL"}},
		{"intermediária RSA curta e expirada", []model.CertInfo{
			{Subject: "CN=folha", Issuer: "CN=AC", KeyAlg: "ECDSA", KeyBits: 256, SigAlg: "SHA256-RSA", NotAfter: future},
			{Subject: "CN=AC", Issuer: "CN=Raiz", KeyAlg: "RSA", KeyBits: 1024, SigAlg: "SHA1-RSA", NotAfter: time.Now().Add(-time.Hour)}},
			StatusClassical, []string{"CERT-RSA-SHORT", "CERT-EXPIRED", "CERT-WEAK-SIGNATURE"}, nil},
		{"SHA-1 só na raiz autoassinada", []model.CertInfo{
			{Subject: "CN=folha", Issuer: "CN=Raiz", KeyAlg: "ECDSA", KeyBits: 256, SigAlg: "ECDSA-SHA256", NotAfter: future},
			{Subject: "CN=Raiz", Issuer: "CN=Raiz", KeyAlg: "RSA", KeyBits: 2048, SigAlg: "SHA1-RSA", NotAfter: future}},
			StatusClassical, nil, []string{"CERT-WEAK-SIGNATURE"}},
	}
	for _, c := range cases {
		a := Assess(tlsRes(func(r *model.TLSResult) { r.Certs = c.chain }))
		got := ids(a)
		if a.AuthStatus != c.auth {
			t.Errorf("%s: auth=%s", c.name, a.AuthStatus)
		}
		for _, id := range c.want {
			if got[id] == 0 {
				t.Errorf("%s: faltou %s em %v", c.name, id, got)
			}
		}
		for _, id := range c.not {
			if got[id] != 0 {
				t.Errorf("%s: %s não deveria aparecer", c.name, id)
			}
		}
	}
}

func TestRSACBCSuiteShowsBothReasons(t *testing.T) {
	a := Assess(tlsRes(func(r *model.TLSResult) { r.Ciphers["TLS1.2"] = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"} }))
	for _, f := range a.Findings {
		if f.ID == "CRYPTO-WEAK-ALGO" {
			if !strings.Contains(f.Detail, "CBC") || !strings.Contains(f.Detail, "sigilo futuro") {
				t.Fatal(f.Detail)
			}
			return
		}
	}
	t.Fatal("achado ausente")
}
