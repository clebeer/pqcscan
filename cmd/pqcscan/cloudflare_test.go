package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqcscan/internal/model"
)

const cfTestToken = "token-de-teste-NAO-VAZAR"

func fakeCF(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("método %s: a ferramenta só pode ler", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer "+cfTestToken {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`)
			return
		}
		result := "null"
		switch {
		case r.URL.Path == "/zones":
			result = `[{"id":"z1","name":"zona.example","status":"active","plan":{"name":"Free Website"},"account":{"name":"Conta"}}]`
		case strings.HasSuffix(r.URL.Path, "/settings"):
			result = `[{"id":"ssl","value":"full"},{"id":"min_tls_version","value":"1.0"},{"id":"tls_1_3","value":"on"},{"id":"always_use_https","value":"on"}]`
		case strings.HasSuffix(r.URL.Path, "/origin_tls_compliance_modes"):
			result = `{"id":"origin_tls_compliance_modes","value":[]}`
		case strings.HasSuffix(r.URL.Path, "/auto_origin_tls_kex"):
			result = `{"id":"auto_origin_tls_kex","value":"on"}`
		case strings.HasSuffix(r.URL.Path, "/certificate_packs"):
			result = `[{"type":"universal","status":"active","certificate_authority":"google","hosts":["zona.example"],"certificates":[{"signature":"ECDSAWithSHA256","issuer":"GoogleTrustServices","expires_on":"2030-01-01T00:00:00Z"}]}]`
		case strings.HasSuffix(r.URL.Path, "/dnssec"):
			result = `{"status":"disabled"}`
		case strings.HasSuffix(r.URL.Path, "/dns_records"):
			result = `[{"name":"localhost","type":"A","content":"127.0.0.1","proxied":false},{"name":"*.zona.example","type":"CNAME","content":"zona.example","proxied":true}]`
		}
		fmt.Fprintf(w, `{"success":true,"errors":[],"result":%s,"result_info":{"page":1,"total_pages":1}}`, result)
	}))
	t.Cleanup(srv.Close)
	oldURL, oldEnv := cfBaseURL, getenv
	cfBaseURL = srv.URL
	getenv = func(k string) string {
		if k == "CLOUDFLARE_API_TOKEN" {
			return cfTestToken
		}
		return ""
	}
	t.Cleanup(func() { cfBaseURL, getenv = oldURL, oldEnv })
}

func TestCloudflarePipeline(t *testing.T) {
	fakeCF(t)
	dir := t.TempDir()
	scanFile := filepath.Join(dir, "cf.json")
	var out, stderr bytes.Buffer
	if err := run([]string{"cloudflare", "-o", scanFile}, nil, &out, &stderr); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	raw, _ := os.ReadFile(scanFile)
	var s model.ScanFile
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s.Cloudflare == nil || len(s.Cloudflare.Zones) != 1 || s.Cloudflare.Zones[0].Settings["ssl"] != "full" || len(s.Results) != 0 {
		t.Fatalf("%s", raw)
	}
	if !strings.Contains(string(raw), `"results": []`) {
		t.Error("results deve ser lista vazia, não null")
	}
	if !strings.Contains(stderr.String(), "zona.example") || !strings.Contains(stderr.String(), "1 zona(s)") {
		t.Errorf("progresso/resumo: %s", stderr.String())
	}
	var cb bytes.Buffer
	if err := run([]string{"cbom", "-i", scanFile, "-o", "-"}, nil, &cb, &stderr); err != nil || !strings.Contains(cb.String(), "service:cloudflare:zona.example") {
		t.Fatalf("cbom: %v", err)
	}
	html := filepath.Join(dir, "r.html")
	if err := run([]string{"report", "-i", scanFile, "-o", html}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	page, _ := os.ReadFile(html)
	if !strings.Contains(string(page), "CF-MIN-TLS") || !strings.Contains(string(page), "CF-ORIGIN-PQ") {
		t.Error("relatório sem os achados da zona")
	}
	for name, data := range map[string]string{"scan": string(raw), "stderr": stderr.String(), "cbom": cb.String(), "html": string(page)} {
		if strings.Contains(data, cfTestToken) {
			t.Errorf("o token vazou em %s", name)
		}
	}
}

func TestCloudflareProbe(t *testing.T) {
	fakeCF(t)
	scanFile := filepath.Join(t.TempDir(), "cf.json")
	var stderr bytes.Buffer
	if err := run([]string{"cloudflare", "-o", scanFile, "--probe", "--timeout", "300ms"}, nil, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	raw, _ := os.ReadFile(scanFile)
	var s model.ScanFile
	json.Unmarshal(raw, &s)
	// só o nome concreto é sondado; o curinga não é um hostname
	if len(s.Results) != 1 || s.Results[0].Target.Host != "localhost" || s.Results[0].Target.Port != 443 || s.Cloudflare == nil {
		t.Fatalf("%s", raw)
	}
}

func TestCloudflareErrors(t *testing.T) {
	fakeCF(t)
	var ee exitError
	var stderr bytes.Buffer
	err := run([]string{"cloudflare", "-o", filepath.Join(t.TempDir(), "x.json"), "--zone", "outra.example"}, nil, &bytes.Buffer{}, &stderr)
	if !errors.As(err, &ee) || ee.code != 3 || !strings.Contains(stderr.String(), "outra.example") {
		t.Errorf("zona inexistente: esperava código 3 e aviso, veio %v / %s", err, stderr.String())
	}
	getenv = func(string) string { return "errado" }
	err = run([]string{"cloudflare", "-o", filepath.Join(t.TempDir(), "x.json")}, nil, &bytes.Buffer{}, &stderr)
	if err == nil || errors.As(err, &ee) || !strings.Contains(err.Error(), "Invalid access token") || strings.Contains(err.Error(), "errado") {
		t.Errorf("token recusado: %v", err)
	}
	getenv = func(string) string { return "" }
	var ue usageError
	if err := run([]string{"cloudflare"}, nil, &bytes.Buffer{}, &stderr); !errors.As(err, &ue) || !strings.Contains(err.Error(), "CLOUDFLARE_API_TOKEN") {
		t.Errorf("sem token: %v", err)
	}
	if err := run([]string{"cloudflare", "--token", "x"}, nil, &bytes.Buffer{}, &stderr); !errors.As(err, &ue) {
		t.Errorf("o token não pode ser aceito por flag: %v", err)
	}
}
