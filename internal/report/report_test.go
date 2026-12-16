package report

import (
	"bytes"
	"encoding/csv"
	"regexp"
	"strings"
	"testing"
	"time"

	"pqcscan/internal/model"
)

func fixture() model.ScanFile {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	return model.ScanFile{Tool: "pqcscan", Version: "0.1.0", Start: now, End: now, Results: []model.ServiceResult{
		{Target: model.Target{Host: "hibrido.example", Port: 443}, IP: "192.0.2.1", Proto: "tls", TLS: &model.TLSResult{
			Versions: []string{"TLS1.2", "TLS1.3"},
			Ciphers:  map[string][]string{"TLS1.3": {"TLS_AES_128_GCM_SHA256"}, "TLS1.2": {"TLS_RSA_WITH_RC4_128_SHA"}},
			Groups:   []string{"X25519MLKEM768", "x25519"},
			Certs:    []model.CertInfo{{Subject: "CN=hibrido.example", Issuer: "CN=AC", SigAlg: "SHA256-RSA", KeyAlg: "RSA", KeyBits: 2048, NotAfter: now.AddDate(5, 0, 0)}},
		}},
		{Target: model.Target{Host: "classico.example", Port: 22}, Proto: "ssh", SSH: &model.SSHResult{Banner: "SSH-2.0-<b>x</b>",
			Kex: []string{"curve25519-sha256"}, HostKeys: []string{"ssh-ed25519"}, Ciphers: []string{"aes256-ctr"}, MACs: []string{"hmac-sha2-256"}}},
		{Target: model.Target{Host: "<script>alert(1)</script>", Port: 443}, Error: "dial tcp: timeout"},
		{Target: model.Target{Host: "=cmd|x", Port: 443}, Error: "-falhou"},
	}}
}

func TestHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := HTML(&buf, fixture()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"hibrido.example:443", "classico.example:22", "Vulnerável", "Híbrido", "Não avaliado",
		"X25519MLKEM768", "PQC-KEX-NONE", "dial tcp: timeout", "CN=hibrido.example", "TLS_RSA_WITH_RC4_128_SHA"} {
		if !strings.Contains(out, want) {
			t.Errorf("faltou %q", want)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") || strings.Contains(out, "<b>x</b>") {
		t.Error("conteúdo não escapado")
	}
	if regexp.MustCompile(`(?i)(src|href)\s*=`).MatchString(out) || regexp.MustCompile(`(?i)url\(|@import`).MatchString(out) {
		t.Error("relatório não deve referenciar recursos externos")
	}
	if strings.Count(out, `<details class="svc"`) != 4 {
		t.Error("um bloco por serviço")
	}
}

func TestHTMLAllFailedAndEmpty(t *testing.T) {
	var buf bytes.Buffer
	s := model.ScanFile{Results: []model.ServiceResult{{Target: model.Target{Host: "x", Port: 1}, Error: "falhou"}, {Target: model.Target{Host: "y", Port: 2}}}}
	if err := HTML(&buf, s); err != nil {
		t.Fatal(err)
	}
	if strings.Count(buf.String(), `class="b na">Não avaliado`) < 4 || !strings.Contains(buf.String(), "sem resultado") {
		t.Error("todos deveriam aparecer como não avaliados")
	}
	buf.Reset()
	if err := HTML(&buf, model.ScanFile{}); err != nil || !strings.Contains(buf.String(), "Nenhum serviço") {
		t.Fatal(err)
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, fixture()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// cabeçalho + híbrido (kex clássico, auth, RC4 + RSA-KEX = mesma suite → 1) + clássico (kex none, auth) + 2 com erro
	if len(rows) != 1+3+2+2 {
		for _, r := range rows {
			t.Log(r)
		}
		t.Fatalf("%d linhas", len(rows))
	}
	if rows[0][0] != "host" || len(rows[0]) != 11 {
		t.Fatal(rows[0])
	}
	last := rows[len(rows)-1]
	if last[0] != "'=cmd|x" || last[4] != "not_assessed" || last[9] != "erro: -falhou" {
		t.Errorf("%q", last)
	}
	for _, r := range rows[1:] {
		if r[0] == "classico.example" && r[7] == "PQC-KEX-NONE" && r[6] == "high" {
			return
		}
	}
	t.Error("achado PQC-KEX-NONE ausente")
}

func TestSummaryCoherence(t *testing.T) {
	s := model.ScanFile{Results: []model.ServiceResult{
		{Target: model.Target{Host: "velho", Port: 22}, Proto: "ssh", SSH: &model.SSHResult{Banner: "SSH-1.5-x"}},
		{Target: model.Target{Host: "novo", Port: 443}, Proto: "tls", TLS: &model.TLSResult{Versions: []string{"TLS1.3"}, Groups: []string{"X25519MLKEM768"},
			Certs: []model.CertInfo{{Subject: "CN=novo", Issuer: "CN=AC", KeyAlg: "OID 1.3.9999.3.6", SigAlg: "OID 1.3.9999.3.6"}}}},
	}}
	v := build(s)
	if v.Assessed != 1 {
		t.Errorf("SSH-1 sem KEXINIT não conta como avaliado: %d", v.Assessed)
	}
	var buf bytes.Buffer
	if err := HTML(&buf, s); err != nil || !strings.Contains(buf.String(), "Desconhecida") {
		t.Errorf("autenticação desconhecida deveria aparecer: %v", err)
	}
}

func TestCloudflareZonesInReport(t *testing.T) {
	s := model.ScanFile{Cloudflare: &model.CloudflareResult{Zones: []model.CFZone{{Name: "zona<x>.example", Plan: "Pro", Status: "active",
		Settings: map[string]string{"ssl": "flexible", "min_tls_version": "1.0", "tls_1_3": "off", "always_use_https": "off", "hsts": "off"},
		Certs:    []model.CFEdgeCert{{Hosts: []string{"zona.example"}, Type: "universal", Status: "active", Signature: "ECDSAWithSHA256"}},
		Records:  []model.CFRecord{{Name: "direto.zona.example", Type: "A", Content: "192.0.2.7"}, {Name: "www.zona.example", Type: "A", Content: "192.0.2.8", Proxied: true}}}}}}
	var buf bytes.Buffer
	if err := HTML(&buf, s); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{"Zonas Cloudflare", "zona&lt;x&gt;.example", "CF-TLS13-OFF", "CF-SSL-MODE", "Registros fora do proxy", "direto.zona.example", "192.0.2.7", "ECDSAWithSHA256", "1 zona(s) Cloudflare", "--probe"} {
		if !strings.Contains(html, want) {
			t.Errorf("relatório sem %q", want)
		}
	}
	if strings.Contains(html, "192.0.2.8") || strings.Contains(html, "zona<x>") {
		t.Error("registro com proxy não entra na tabela de fora do proxy; nomes devem ser escapados")
	}
	buf.Reset()
	if err := CSV(&buf, s); err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(&buf).ReadAll()
	found := false
	for _, r := range rows[1:] {
		if r[0] == "zona<x>.example" && r[3] == "cloudflare" && r[4] == "vulnerable" && r[7] == "CF-TLS13-OFF" {
			found = true
		}
	}
	if !found {
		t.Errorf("CSV sem a linha da zona: %v", rows)
	}
}

func TestZoneConfigNotRead(t *testing.T) {
	// só um endpoint de origem respondeu: o resto é "não lido", não "desativado"
	cfg := map[string]string{}
	for _, kv := range zoneConfig(model.CFZone{Name: "z.example", Settings: map[string]string{"origin_tls_compliance_modes": ""}}) {
		cfg[kv.Key] = kv.Value
	}
	if cfg["HSTS"] != "não lido" || cfg["Cifras"] != "não lido" || cfg["TLS 1.3"] != "não lido" || cfg["Exigências de troca de chaves com a origem"] != "nenhuma" {
		t.Errorf("%v", cfg)
	}
}
