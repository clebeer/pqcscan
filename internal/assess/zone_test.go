package assess

import (
	"strings"
	"testing"
	"time"

	"pqcscan/internal/model"
)

func goodZone() model.CFZone {
	return model.CFZone{Name: "boa.example", Status: "active",
		Settings: map[string]string{"ssl": "strict", "min_tls_version": "1.2", "tls_1_3": "zrt", "always_use_https": "on",
			"origin_tls_compliance_modes": "pqh", "auto_origin_tls_kex": "on", "hsts": "on", "ciphers": "default"},
		HSTS:    &model.CFHSTS{Enabled: true, MaxAge: 31536000},
		Certs:   []model.CFEdgeCert{{Hosts: []string{"boa.example"}, Type: "universal", Status: "active", Signature: "ECDSAWithSHA256", ExpiresOn: time.Now().Add(60 * 24 * time.Hour)}},
		DNSSEC:  &model.CFDNSSEC{Status: "active", Algorithm: "13"},
		Records: []model.CFRecord{{Name: "boa.example", Type: "A", Content: "192.0.2.1", Proxied: true}}}
}

func zoneIDs(a Assessment) map[string]string {
	m := map[string]string{}
	for _, f := range a.Findings {
		m[f.ID] = f.Severity
	}
	return m
}

func TestZoneGood(t *testing.T) {
	a := Zone(goodZone())
	got := zoneIDs(a)
	if a.KexStatus != StatusHybrid || a.AuthStatus != StatusClassical {
		t.Errorf("kex=%s auth=%s", a.KexStatus, a.AuthStatus)
	}
	if len(got) != 2 || got["PQC-AUTH-CLASSICAL"] != "medium" || got["CF-DNSSEC-CLASSICAL"] != "info" {
		t.Errorf("zona bem configurada só tem os dois achados inevitáveis hoje: %v", got)
	}
}

func TestZoneBad(t *testing.T) {
	z := goodZone()
	z.Settings = map[string]string{"ssl": "flexible", "min_tls_version": "1.0", "tls_1_3": "off", "always_use_https": "off",
		"origin_tls_compliance_modes": "", "auto_origin_tls_kex": "off", "hsts": "off", "ciphers": "custom"}
	z.HSTS = nil
	z.Ciphers = []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA", "AES128-GCM-SHA256", "DES-CBC3-SHA"}
	z.Certs = append(z.Certs, model.CFEdgeCert{Hosts: []string{"x.boa.example"}, Type: "custom", Status: "active", Signature: "SHA256WithRSA", ExpiresOn: time.Now().Add(3 * 24 * time.Hour)},
		model.CFEdgeCert{Hosts: []string{"velho.boa.example"}, Type: "custom", Status: "active", Signature: "SHA1WithRSA", ExpiresOn: time.Now().Add(-time.Hour)},
		model.CFEdgeCert{Hosts: []string{"pendente.boa.example"}, Type: "advanced", Status: "pending_validation"})
	z.DNSSEC = &model.CFDNSSEC{Status: "disabled"}
	z.Records = append(z.Records, model.CFRecord{Name: "direto.boa.example", Type: "A", Content: "192.0.2.9"})
	z.Errors = []string{"dnssec: HTTP 403"}
	a := Zone(z)
	got := zoneIDs(a)
	if a.KexStatus != StatusVulnerable {
		t.Errorf("TLS 1.3 desligado = sem troca híbrida: %s", a.KexStatus)
	}
	want := map[string]string{"CF-TLS13-OFF": "high", "CF-SSL-MODE": "high", "CF-MIN-TLS": "medium", "CF-HTTPS-NOT-FORCED": "medium",
		"CF-HSTS-OFF": "low", "CF-WEAK-CIPHERS": "medium", "CF-CERT-EXPIRING": "medium", "CERT-EXPIRED": "medium", "CERT-WEAK-SIGNATURE": "medium",
		"CF-DNSSEC-OFF": "low", "CF-DNS-UNPROXIED": "low", "CF-NOT-READ": "info", "PQC-AUTH-CLASSICAL": "medium"}
	for id, sev := range want {
		if got[id] != sev {
			t.Errorf("%s: veio %q, esperava %q", id, got[id], sev)
		}
	}
	// origem em texto claro (flexible): não faz sentido cobrar PQ na origem
	if _, ok := got["CF-ORIGIN-PQ"]; ok {
		t.Error("CF-ORIGIN-PQ não se aplica ao modo flexible")
	}
	for _, f := range a.Findings {
		if f.ID == "CF-WEAK-CIPHERS" && (strings.Contains(f.Detail, "ECDHE-ECDSA-AES128-GCM-SHA256") || !strings.Contains(f.Detail, "AES128-GCM-SHA256") || !strings.Contains(f.Detail, "DES-CBC3-SHA")) {
			t.Errorf("cifras fracas: %s", f.Detail)
		}
		if f.ID == "CF-DNS-UNPROXIED" && !strings.Contains(f.Detail, "direto.boa.example") {
			t.Errorf("registros: %s", f.Detail)
		}
	}
	if a.Findings[0].Severity != "high" {
		t.Error("achados devem sair ordenados por severidade")
	}
}

func TestZoneOriginAndEdgeCases(t *testing.T) {
	z := goodZone()
	z.Settings["origin_tls_compliance_modes"] = "fips"
	z.Settings["ssl"] = "full"
	got := zoneIDs(Zone(z))
	if got["CF-ORIGIN-PQ"] != "low" || got["CF-SSL-MODE"] != "medium" {
		t.Errorf("%v", got)
	}
	// configuração não lida: nada é afirmado
	a := Zone(model.CFZone{Name: "x.example", Status: "active", Errors: []string{"settings: HTTP 403"}})
	if a.KexStatus != StatusNotAssessed || a.AuthStatus != StatusNotAssessed || len(a.Findings) != 1 || a.Findings[0].ID != "CF-NOT-READ" {
		t.Errorf("%+v", a)
	}
	// zona pausada: a borda não está no caminho
	z = goodZone()
	z.Paused = true
	a = Zone(z)
	if a.KexStatus != StatusNotAssessed || zoneIDs(a)["CF-ZONE-INACTIVE"] != "info" {
		t.Errorf("%+v", a)
	}
	// assinatura pós-quântica e desconhecida
	z = goodZone()
	z.Certs[0].Signature = "MLDSA65"
	if a := Zone(z); a.AuthStatus != StatusPQC {
		t.Errorf("auth=%s", a.AuthStatus)
	}
	z.Certs[0].Signature = "AlgoNovo"
	if a := Zone(z); a.AuthStatus != StatusUnknown {
		t.Errorf("auth=%s", a.AuthStatus)
	}
}

func TestZoneNeverAssertsWhatWasNotRead(t *testing.T) {
	// valor inesperado de tls_1_3: não é "desligado"
	z := goodZone()
	z.Settings["tls_1_3"] = ""
	a := Zone(z)
	if _, bad := zoneIDs(a)["CF-TLS13-OFF"]; bad || a.KexStatus != StatusNotAssessed {
		t.Errorf("tls_1_3 vazio: kex=%s %v", a.KexStatus, zoneIDs(a))
	}
	// HSTS e origem não lidos: sem achado
	z = goodZone()
	delete(z.Settings, "hsts")
	delete(z.Settings, "origin_tls_compliance_modes")
	z.HSTS = nil
	got := zoneIDs(Zone(z))
	if _, bad := got["CF-HSTS-OFF"]; bad {
		t.Error("HSTS não lido não pode virar CF-HSTS-OFF")
	}
	if _, bad := got["CF-ORIGIN-PQ"]; bad {
		t.Error("origem não lida não pode virar CF-ORIGIN-PQ")
	}
	// sem HTTPS não há troca híbrida, mesmo com TLS 1.3 ligado
	z = goodZone()
	z.Settings["ssl"] = "off"
	if a := Zone(z); a.KexStatus != StatusVulnerable {
		t.Errorf("ssl off: kex=%s", a.KexStatus)
	}
}
