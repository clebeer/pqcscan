package cbom

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"pqcscan/internal/model"
)

func fixture() model.ScanFile {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	return model.ScanFile{Tool: "pqcscan", Version: "0.1.0", Start: now, End: now, Results: []model.ServiceResult{
		{Target: model.Target{Host: "a.example", Port: 443}, IP: "192.0.2.1", Proto: "tls", TLS: &model.TLSResult{
			Versions: []string{"TLS1.2", "TLS1.3"},
			Ciphers:  map[string][]string{"TLS1.3": {"TLS_AES_128_GCM_SHA256"}, "TLS1.2": {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
			Groups:   []string{"X25519MLKEM768", "x25519"},
			Certs: []model.CertInfo{{Subject: "CN=a.example", Issuer: "CN=AC \"Teste\" <x>", Serial: "2a", NotBefore: now, NotAfter: now.AddDate(1, 0, 0),
				SigAlg: "SHA256-RSA", KeyAlg: "RSA", KeyBits: 2048, SHA256: "abcd"}},
		}},
		{Target: model.Target{Host: "::1", Port: 22}, Proto: "ssh", SSH: &model.SSHResult{Banner: "SSH-2.0-x",
			Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"},
			Ciphers: []string{"aes256-gcm@openssh.com"}, MACs: []string{"hmac-sha2-256"}}},
		{Target: model.Target{Host: "b.example", Port: 8443}, Proto: "tls", TLS: &model.TLSResult{
			Versions: []string{"TLS1.3"}, Ciphers: map[string][]string{"TLS1.3": {"TLS_AES_128_GCM_SHA256"}}, Groups: []string{"x25519"}}},
		{Target: model.Target{Host: "falhou.example", Port: 443}, Error: "timeout"},
	}}
}

func validate(t *testing.T, doc []byte) {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, f := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		raw, err := os.ReadFile("testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+f, schema); err != nil {
			t.Fatal(err)
		}
	}
	sch, err := c.Compile("http://cyclonedx.org/schema/bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("CBOM inválido: %v\n%s", err, doc)
	}
}

func parse(t *testing.T, doc []byte) bom {
	t.Helper()
	var b bom
	if err := json.Unmarshal(doc, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGenerateValidatesSchema(t *testing.T) {
	doc, err := Generate(fixture())
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
}

func TestGenerateContent(t *testing.T) {
	doc, _ := Generate(fixture())
	b := parse(t, doc)
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != "1.6" {
		t.Fatal(b.BOMFormat, b.SpecVersion)
	}
	if len(b.Services) != 3 {
		t.Fatalf("serviços: %+v", b.Services)
	}
	for _, s := range b.Services {
		if s.Name == "falhou.example:443" {
			t.Fatal("alvo com erro não deveria estar no CBOM")
		}
	}
	if b.Services[1].Endpoints[0] != "ssh://[::1]:22" {
		t.Errorf("endpoint IPv6: %v", b.Services[1].Endpoints)
	}
	refs := map[string]int{}
	byRef := map[string]component{}
	for _, c := range b.Components {
		refs[c.BOMRef]++
		byRef[c.BOMRef] = c
	}
	for ref, n := range refs {
		if n != 1 {
			t.Errorf("%s aparece %d vezes", ref, n)
		}
	}
	h := byRef["crypto:algorithm:kex:X25519MLKEM768"]
	if h.CryptoProperties.AlgorithmProperties == nil || h.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 3 || h.Properties[0].Value != "hybrid" {
		t.Errorf("%+v", h)
	}
	if _, ok := byRef["crypto:algorithm:kex:x25519"]; !ok {
		t.Error("x25519 ausente")
	}
	if c := byRef["crypto:certificate:abcd"]; c.CryptoProperties.CertificateProperties == nil ||
		c.CryptoProperties.CertificateProperties.SignatureAlgorithmRef != "crypto:algorithm:signature:SHA256-RSA" {
		t.Errorf("certificado: %+v", c)
	}
	p := byRef["crypto:protocol:a.example:443:tls:1.3"].CryptoProperties.ProtocolProperties
	if p == nil || p.Version != "1.3" || len(p.CipherSuites) != 1 || p.CipherSuites[0].Identifiers[0] != "0x13" {
		t.Errorf("protocolo: %+v", p)
	}
	known := map[string]bool{}
	for r := range refs {
		known[r] = true
	}
	for _, s := range b.Services {
		known[s.BOMRef] = true
	}
	deps := map[string][]string{}
	for _, d := range b.Dependencies {
		if !known[d.Ref] {
			t.Errorf("dependência de ref desconhecida %s", d.Ref)
		}
		for _, x := range d.DependsOn {
			if !known[x] {
				t.Errorf("%s depende de ref desconhecida %s", d.Ref, x)
			}
		}
		deps[d.Ref] = d.DependsOn
	}
	if len(deps["service:tls:a.example:443"]) != 2 {
		t.Errorf("serviço → protocolos: %v", deps["service:tls:a.example:443"])
	}
	found := false
	for _, x := range deps["crypto:protocol:a.example:443:tls:1.3"] {
		found = found || x == "crypto:algorithm:kex:X25519MLKEM768"
	}
	if !found {
		t.Error("protocolo deveria depender do grupo híbrido")
	}
}

func TestGenerateDeterministic(t *testing.T) {
	strip := func(doc []byte) bom { b := parse(t, doc); b.SerialNumber = ""; return b }
	a, _ := Generate(fixture())
	b, _ := Generate(fixture())
	ja, _ := json.Marshal(strip(a))
	jb, _ := json.Marshal(strip(b))
	if !bytes.Equal(ja, jb) {
		t.Fatal("saída não determinística")
	}
	if parse(t, a).SerialNumber == parse(t, b).SerialNumber {
		t.Fatal("serial deveria ser único")
	}
}

func TestGenerateAllFailed(t *testing.T) {
	s := model.ScanFile{Results: []model.ServiceResult{{Target: model.Target{Host: "x", Port: 1}, Error: "falhou"}}}
	doc, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	if b := parse(t, doc); len(b.Components) != 0 || len(b.Services) != 0 {
		t.Fatalf("%+v", b)
	}
	doc, _ = Generate(model.ScanFile{})
	validate(t, doc)
}

func TestSameNameDifferentKindDoNotCollide(t *testing.T) {
	s := model.ScanFile{Results: []model.ServiceResult{
		{Target: model.Target{Host: "h", Port: 22}, Proto: "ssh", SSH: &model.SSHResult{
			Kex: []string{"RSA"}, HostKeys: []string{"ssh-ed25519"}, Ciphers: []string{"none"}, MACs: []string{"none"}}},
		{Target: model.Target{Host: "t", Port: 443}, Proto: "tls", TLS: &model.TLSResult{Versions: []string{"TLS1.3"},
			Certs: []model.CertInfo{{Subject: "CN=t", SHA256: "ff", KeyAlg: "RSA", SigAlg: "SHA256-RSA"}}}},
	}}
	doc, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	prim := map[string]string{}
	for _, c := range parse(t, doc).Components {
		if p := c.CryptoProperties.AlgorithmProperties; p != nil {
			prim[c.BOMRef] = p.Primitive
		}
	}
	if prim["crypto:algorithm:cipher:none"] == "" || prim["crypto:algorithm:mac:none"] != "mac" {
		t.Errorf("cifra e MAC 'none' deveriam ser componentes distintos: %v", prim)
	}
	if prim["crypto:algorithm:signature:RSA"] != "signature" || prim["crypto:algorithm:kex:RSA"] != "key-agree" {
		t.Errorf("KEX 'RSA' de um servidor não pode redefinir a chave RSA de outro: %v", prim)
	}
}

func TestSamePortBothProtocols(t *testing.T) {
	s := model.ScanFile{Results: []model.ServiceResult{
		{Target: model.Target{Host: "h", Port: 22, Proto: "ssh"}, Proto: "ssh", SSH: &model.SSHResult{Kex: []string{"curve25519-sha256"}}},
		{Target: model.Target{Host: "h", Port: 22, Proto: "tls"}, Proto: "tls", TLS: &model.TLSResult{Versions: []string{"TLS1.3"}, Groups: []string{"x25519"}}},
	}}
	doc, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	b := parse(t, doc)
	if len(b.Services) != 2 || b.Services[0].BOMRef == b.Services[1].BOMRef {
		t.Fatalf("os dois protocolos na mesma porta devem virar dois serviços: %+v", b.Services)
	}
}

func cfScan() model.ScanFile {
	return model.ScanFile{Cloudflare: &model.CloudflareResult{Zones: []model.CFZone{
		{ID: "z1", Name: "zona.example", Status: "active",
			Settings: map[string]string{"ssl": "strict", "min_tls_version": "1.2", "tls_1_3": "on"},
			Ciphers:  []string{"ECDHE-ECDSA-AES128-GCM-SHA256"},
			Certs: []model.CFEdgeCert{
				{Hosts: []string{"zona.example", "*.zona.example"}, Type: "universal", Authority: "lets_encrypt", Status: "active", Signature: "ECDSAWithSHA256", Issuer: "LetsEncrypt"},
				{Hosts: []string{"x.zona.example"}, Type: "advanced", Status: "pending_validation"}},
			DNSSEC: &model.CFDNSSEC{Status: "active", Algorithm: "13"}},
		{ID: "z2", Name: "naolida.example", Errors: []string{"settings: HTTP 403"}},
	}}}
}

func TestCloudflareZones(t *testing.T) {
	doc, err := Generate(cfScan())
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	b := parse(t, doc)
	if len(b.Services) != 1 || b.Services[0].BOMRef != "service:cloudflare:zona.example" {
		t.Fatalf("só a zona lida vira serviço: %+v", b.Services)
	}
	refs := map[string]bool{}
	for _, c := range b.Components {
		refs[c.BOMRef] = true
	}
	for _, want := range []string{"crypto:protocol:cloudflare:zona.example:tls:1.2", "crypto:protocol:cloudflare:zona.example:tls:1.3",
		"crypto:algorithm:kex:X25519MLKEM768", "crypto:algorithm:signature:ECDSA-SHA256", "crypto:algorithm:dnssec:ECDSAP256SHA256",
		"crypto:certificate:cloudflare:zona.example:zona.example, *.zona.example:ECDSAWithSHA256"} {
		if !refs[want] {
			t.Errorf("faltou o componente %s", want)
		}
	}
	if refs["crypto:protocol:cloudflare:zona.example:tls:1.1"] {
		t.Error("TLS 1.1 está abaixo da versão mínima")
	}
	for r := range refs {
		if strings.Contains(r, "x.zona.example") {
			t.Errorf("certificado pendente não entra no inventário: %s", r)
		}
	}
}

func TestCloudflareUnknownSigAndHomonyms(t *testing.T) {
	s := cfScan()
	z := s.Cloudflare.Zones[0]
	z.Certs = []model.CFEdgeCert{{Hosts: []string{"zona.example"}, Type: "custom", Status: "active", Signature: "SM2WithSM3"}}
	other := z
	other.ID = "z9"
	other.Settings = map[string]string{"ssl": "strict", "min_tls_version": "1.0", "tls_1_3": "off"}
	s.Cloudflare.Zones = []model.CFZone{z, other}
	doc, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	b := parse(t, doc)
	if len(b.Services) != 2 || b.Services[0].BOMRef == b.Services[1].BOMRef {
		t.Fatalf("zonas homônimas de contas diferentes são serviços distintos: %+v", b.Services)
	}
	if !strings.Contains(string(doc), `"crypto:protocol:cloudflare:zona.example#z9:tls:1.0"`) || strings.Contains(string(doc), `"crypto:protocol:cloudflare:zona.example:tls:1.0"`) {
		t.Error("os protocolos das zonas homônimas não podem se misturar")
	}
	i := strings.Index(string(doc), `"bom-ref": "crypto:algorithm:signature:SM2-SM3"`)
	if i < 0 || !strings.Contains(string(doc)[i:i+400], `"value": "unknown"`) {
		t.Error("assinatura não reconhecida deve sair como unknown, não classical")
	}
}
