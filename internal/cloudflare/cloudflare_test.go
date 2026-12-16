package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "tok-SEGREDO-123"

// fake simula a API: duas zonas em páginas separadas; a segunda não deixa ler o DNSSEC.
func fake(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	ok := func(w http.ResponseWriter, result string, info string) {
		if info == "" {
			info = `{"page":1,"total_pages":1}`
		}
		fmt.Fprintf(w, `{"success":true,"errors":[],"messages":[],"result":%s,"result_info":%s}`, result, info)
	}
	var throttled atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/zones", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			ok(w, `[{"id":"z2","name":"dois.example","status":"active","paused":false,"plan":{"name":"Free Website"},"account":{"name":"Conta"}}]`, `{"page":2,"total_pages":2}`)
			return
		}
		ok(w, `[{"id":"z1","name":"um.example","status":"active","paused":false,"plan":{"name":"Pro Website"},"account":{"name":"Conta"}}]`, `{"page":1,"total_pages":2}`)
	})
	mux.HandleFunc("/zones/{id}/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "z1" && throttled.CompareAndSwap(false, true) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ok(w, `[{"id":"ssl","value":"strict"},{"id":"min_tls_version","value":"1.2"},{"id":"tls_1_3","value":"zrt"},
			{"id":"always_use_https","value":"on"},{"id":"ciphers","value":["ECDHE-ECDSA-AES128-GCM-SHA256","AES128-SHA"]},
			{"id":"security_header","value":{"strict_transport_security":{"enabled":true,"max_age":31536000,"include_subdomains":true,"preload":false}}},
			{"id":"browser_cache_ttl","value":14400}]`, "")
	})
	mux.HandleFunc("/zones/{id}/settings/origin_tls_compliance_modes", func(w http.ResponseWriter, r *http.Request) {
		ok(w, `{"id":"origin_tls_compliance_modes","value":["pqh"]}`, "")
	})
	mux.HandleFunc("/zones/{id}/settings/auto_origin_tls_kex", func(w http.ResponseWriter, r *http.Request) {
		ok(w, `{"id":"auto_origin_tls_kex","value":"on"}`, "")
	})
	mux.HandleFunc("/zones/{id}/ssl/certificate_packs", func(w http.ResponseWriter, r *http.Request) {
		ok(w, `[{"id":"p1","type":"universal","status":"active","certificate_authority":"lets_encrypt","hosts":["um.example","*.um.example"],
			"certificates":[{"signature":"ECDSAWithSHA256","issuer":"LetsEncrypt","expires_on":"2027-03-01T00:00:00Z","status":"active"},
			{"signature":"SHA256WithRSA","issuer":"LetsEncrypt","expires_on":"2027-03-01T00:00:00Z","status":"active"}]}]`, "")
	})
	mux.HandleFunc("/zones/{id}/dnssec", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "z2" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}`)
			return
		}
		ok(w, `{"status":"active","algorithm":"13","digest_algorithm":"SHA256"}`, "")
	})
	mux.HandleFunc("/zones/{id}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		ok(w, `[{"name":"um.example","type":"A","content":"192.0.2.1","proxied":true},{"name":"direto.um.example","type":"A","content":"192.0.2.2","proxied":false},
			{"name":"um.example","type":"TXT","content":"v=spf1 -all","proxied":false}]`, "")
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("método %s em %s: o cliente só pode ler", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func client(srv *httptest.Server, token string) *Client {
	c, err := New(token)
	if err != nil {
		panic(err)
	}
	c.BaseURL = srv.URL
	c.retryWait = func(time.Duration) time.Duration { return time.Millisecond }
	return c
}

func TestCollect(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits)
	res, missing, err := client(srv, testToken).Collect(context.Background(), Options{})
	if err != nil || len(missing) != 0 || len(res.Zones) != 2 {
		t.Fatalf("%+v %v %v", res, missing, err)
	}
	z := res.Zones[1] // as zonas saem em ordem alfabética
	if z.Name != "um.example" || z.Plan != "Pro Website" || z.Settings["ssl"] != "strict" || z.Settings["tls_1_3"] != "zrt" ||
		z.Settings["origin_tls_compliance_modes"] != "pqh" || z.Settings["auto_origin_tls_kex"] != "on" || z.Settings["hsts"] != "on" || z.Settings["ciphers"] != "custom" {
		t.Errorf("configurações: %+v", z)
	}
	if _, ok := z.Settings["browser_cache_ttl"]; ok {
		t.Error("configuração sem relação com criptografia não deve ser guardada")
	}
	if len(z.Ciphers) != 2 || z.HSTS == nil || !z.HSTS.Enabled || z.HSTS.MaxAge != 31536000 {
		t.Errorf("cifras/HSTS: %+v %+v", z.Ciphers, z.HSTS)
	}
	if len(z.Certs) != 2 || z.Certs[0].Signature != "ECDSAWithSHA256" || z.Certs[0].Authority != "lets_encrypt" || z.Certs[0].ExpiresOn.Year() != 2027 || len(z.Certs[0].Hosts) != 2 {
		t.Errorf("certificados: %+v", z.Certs)
	}
	if z.DNSSEC == nil || z.DNSSEC.Status != "active" || z.DNSSEC.Algorithm != "13" {
		t.Errorf("dnssec: %+v", z.DNSSEC)
	}
	if len(z.Records) != 2 || z.Records[1].Name != "direto.um.example" || z.Records[1].Proxied {
		t.Errorf("registros (só A/AAAA/CNAME): %+v", z.Records)
	}
	if len(z.Errors) != 0 {
		t.Errorf("erros inesperados: %v", z.Errors)
	}
	// permissão ausente em um endpoint não derruba a zona
	z2 := res.Zones[0]
	if z2.DNSSEC != nil || len(z2.Errors) != 1 || !strings.Contains(z2.Errors[0], "dnssec") || z2.Settings["ssl"] != "strict" {
		t.Errorf("zona com endpoint negado: %+v", z2)
	}
	out, _ := json.Marshal(res)
	if strings.Contains(string(out), testToken) {
		t.Error("o token apareceu na saída")
	}
}

func TestCollectZoneFilter(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits)
	res, missing, err := client(srv, testToken).Collect(context.Background(), Options{Zones: []string{"DOIS.example", "outra.example"}})
	if err != nil || len(res.Zones) != 1 || res.Zones[0].Name != "dois.example" || len(missing) != 1 || missing[0] != "outra.example" {
		t.Fatalf("%+v %v %v", res.Zones, missing, err)
	}
}

func TestBadToken(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits)
	_, _, err := client(srv, "errado-XYZ").Collect(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "Invalid access token") || strings.Contains(err.Error(), "errado-XYZ") {
		t.Fatalf("erro deveria citar a recusa sem o token: %v", err)
	}
	for _, bad := range []string{"", "a b", "x\r\nHost: evil"} {
		if _, err := New(bad); err == nil {
			t.Errorf("token %q deveria ser recusado", bad)
		}
	}
}

func TestNoRedirectAndCancel(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/zones", http.StatusFound)
	}))
	defer redir.Close()
	if _, _, err := client(redir, testToken).Collect(context.Background(), Options{}); err == nil || elsewhere.Load() != 0 {
		t.Fatalf("redirecionamento não pode ser seguido: err=%v, chamadas=%d", err, elsewhere.Load())
	}
	var hits atomic.Int32
	srv := fake(t, &hits)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := client(srv, testToken).Collect(ctx, Options{}); err == nil {
		t.Fatal("contexto cancelado deveria dar erro")
	}
}

// partial devolve respostas nulas, sem total_pages e zonas homônimas.
func TestPartialAndOddResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result, p := "null", r.URL.Path
		switch {
		case p == "/zones":
			result = `[{"id":"a1","name":"a.example","status":"active"},{"id":"a2","name":"a.example","status":"active"}]`
		case strings.HasSuffix(p, "/settings"):
			result = `[{"id":"ssl","value":"strict"},{"id":"tls_1_3","value":null}]`
		case strings.HasSuffix(p, "/origin_tls_compliance_modes"):
			result = `{"id":"origin_tls_compliance_modes","value":[]}`
		case strings.HasSuffix(p, "/dns_records"):
			n := 50
			if r.URL.Query().Get("page") == "2" {
				n = 10
			} else if r.URL.Query().Get("page") != "1" {
				n = 0
			}
			recs := make([]string, n)
			for i := range recs {
				recs[i] = fmt.Sprintf(`{"name":"h%s-%d.a.example","type":"A","content":"192.0.2.1","proxied":false}`, r.URL.Query().Get("page"), i)
			}
			result = "[" + strings.Join(recs, ",") + "]"
		}
		// sem total_pages
		fmt.Fprintf(w, `{"success":true,"errors":[],"result":%s,"result_info":{"count":1}}`, result)
	}))
	defer srv.Close()
	res, missing, err := client(srv, testToken).Collect(context.Background(), Options{Zones: []string{"a.example"}})
	if err != nil || len(missing) != 0 || len(res.Zones) != 2 {
		t.Fatalf("zonas homônimas devem vir as duas: %d %v %v", len(res.Zones), missing, err)
	}
	z := res.Zones[0]
	if len(z.Records) != 60 {
		t.Errorf("paginação sem total_pages truncou: %d registros", len(z.Records))
	}
	if _, ok := z.Settings["tls_1_3"]; ok {
		t.Error("valor nulo não é configuração lida")
	}
	if _, ok := z.Settings["hsts"]; ok {
		t.Error("security_header ausente: HSTS não foi lido")
	}
	if v, ok := z.Settings["origin_tls_compliance_modes"]; !ok || v != "" {
		t.Errorf("lista vazia é valor lido: %q %v", v, ok)
	}
	if _, ok := z.Settings["auto_origin_tls_kex"]; ok {
		t.Error("result null não é configuração lida")
	}
	errs := strings.Join(z.Errors, " | ")
	if z.DNSSEC != nil || !strings.Contains(errs, "dnssec") || !strings.Contains(errs, "auto_origin_tls_kex") {
		t.Errorf("respostas vazias devem ficar como não lidas: dnssec=%+v erros=%s", z.DNSSEC, errs)
	}
}
