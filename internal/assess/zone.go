package assess

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"pqcscan/internal/model"
)

var dnssecAlgos = map[string]string{"5": "RSASHA1", "7": "RSASHA1-NSEC3-SHA1", "8": "RSASHA256", "10": "RSASHA512",
	"13": "ECDSAP256SHA256", "14": "ECDSAP384SHA384", "15": "ED25519", "16": "ED448"}

// DNSSECAlgo devolve o nome do algoritmo de DNSSEC a partir do número IANA.
func DNSSECAlgo(n string) string {
	if name, ok := dnssecAlgos[n]; ok {
		return name
	}
	if n == "" {
		return "desconhecido"
	}
	return "algoritmo " + n
}

// weakCFCipher explica por que uma cifra (nome no estilo OpenSSL, como a
// Cloudflare lista) é fraca; "" se não for.
func weakCFCipher(name string) string {
	n := strings.ToUpper(name)
	aead := strings.Contains(n, "GCM") || strings.Contains(n, "CHACHA20") || strings.Contains(n, "CCM")
	switch {
	case strings.Contains(n, "DES") || strings.Contains(n, "RC4") || strings.Contains(n, "NULL"):
		return "cifra obsoleta"
	case !aead:
		return "modo CBC"
	case !strings.HasPrefix(n, "ECDHE-") && !strings.HasPrefix(n, "DHE-") && !strings.HasPrefix(n, "TLS_") && !strings.HasPrefix(n, "AEAD-"):
		return "troca de chaves por RSA, sem sigilo futuro"
	}
	return ""
}

// SigCategory classifica o nome de assinatura que a API devolve para um
// certificado de borda: "classical", "pqc" ou "unknown".
func SigCategory(sig string) Status {
	n := strings.ToUpper(strings.NewReplacer("-", "", "_", "").Replace(sig))
	switch {
	case strings.Contains(n, "MLDSA") || strings.Contains(n, "SLHDSA") || strings.Contains(n, "FALCON") || strings.Contains(n, "DILITHIUM"):
		return StatusPQC
	case strings.Contains(n, "RSA") || strings.Contains(n, "ECDSA") || strings.Contains(n, "ED25519") || strings.Contains(n, "ED448"):
		return StatusClassical
	}
	return StatusUnknown
}

// Zone avalia a configuração de uma zona Cloudflare. É estado configurado,
// lido da API, e não o que foi observado na rede.
func Zone(z model.CFZone) Assessment {
	a := Assessment{KexStatus: StatusNotAssessed, AuthStatus: StatusNotAssessed}
	defer func() {
		sort.SliceStable(a.Findings, func(i, j int) bool { return sevRank[a.Findings[i].Severity] < sevRank[a.Findings[j].Severity] })
	}()
	if len(z.Errors) > 0 {
		a.add("info", "CF-NOT-READ", "Parte da configuração não pôde ser lida",
			"A API recusou ou falhou em: "+strings.Join(z.Errors, "; ")+". Os itens correspondentes não foram avaliados.",
			"Conferir as permissões do token (Zone, Zone Settings, SSL and Certificates e DNS, todas Read).")
	}
	active := !z.Paused && (z.Status == "" || z.Status == "active")
	if !active {
		a.add("info", "CF-ZONE-INACTIVE", "Zona pausada ou inativa na Cloudflare",
			fmt.Sprintf("Estado %q, pausada=%v: o tráfego não passa pela borda, então a configuração abaixo não está em vigor.", z.Status, z.Paused),
			"Varrer os servidores de origem diretamente com o comando scan.")
	}
	s := z.Settings
	if s != nil {
		a.zoneSettings(z, active)
	}
	a.zoneCerts(z.Certs)

	if d := z.DNSSEC; d != nil {
		if d.Status != "active" {
			a.add("low", "CF-DNSSEC-OFF", "DNSSEC desativado",
				fmt.Sprintf("Estado do DNSSEC: %q. Sem ele, respostas DNS da zona podem ser forjadas no caminho.", d.Status),
				"Ativar o DNSSEC na zona e publicar o registro DS no registrador.")
		} else {
			a.add("info", "CF-DNSSEC-CLASSICAL", "DNSSEC assinado com algoritmo clássico",
				"A zona é assinada com "+DNSSECAlgo(d.Algorithm)+", forjável por um computador quântico. Ainda não há algoritmo pós-quântico padronizado para DNSSEC; o risco não é retroativo.",
				"Nenhuma ação agora; acompanhar a padronização.")
		}
	}

	var direct []string
	for _, r := range z.Records {
		if !r.Proxied {
			direct = append(direct, r.Name+" ("+r.Type+")")
		}
	}
	if direct = dedup(direct); len(direct) > 0 {
		shown := direct
		if len(shown) > 15 {
			shown = append(append([]string{}, shown[:15]...), fmt.Sprintf("e mais %d", len(direct)-15))
		}
		a.add("low", "CF-DNS-UNPROXIED", fmt.Sprintf("Registros fora do proxy (%d)", len(direct)),
			"Estes nomes apontam direto para o destino, sem passar pela borda; a configuração TLS da zona não vale para eles: "+strings.Join(shown, ", ")+".",
			"Varrer esses nomes com o comando scan (ou usar --probe) e ativar o proxy onde fizer sentido.")
	}
	return a
}

func (a *Assessment) zoneSettings(z model.CFZone, active bool) {
	s := z.Settings
	// só "on", "zrt" e "off" são afirmações; outro valor fica sem avaliação
	if v := s["tls_1_3"]; v == "on" || v == "zrt" || v == "off" {
		on := v != "off"
		if active && on {
			a.KexStatus = StatusHybrid
		} else if active {
			a.KexStatus = StatusVulnerable
		}
		if !on {
			a.add("high", "CF-TLS13-OFF", "TLS 1.3 desligado na zona",
				"A troca de chaves híbrida (X25519MLKEM768) da Cloudflare só existe em TLS 1.3. Com ele desligado, todo o tráfego dos visitantes usa troca clássica e pode ser gravado hoje para ser decifrado no futuro.",
				"Ligar o TLS 1.3 em SSL/TLS > Edge Certificates.")
		}
	}
	mode := s["ssl"]
	switch mode {
	case "off":
		if active {
			a.KexStatus = StatusVulnerable // sem HTTPS não há troca de chaves nenhuma
		}
		a.add("high", "CF-SSL-MODE", "Criptografia desligada (modo Off)",
			"A zona não usa HTTPS: visitantes e origem trafegam em texto claro.", "Usar o modo Full (strict).")
	case "flexible":
		a.add("high", "CF-SSL-MODE", "Origem em texto claro (modo Flexible)",
			"A Cloudflare fala HTTPS com o visitante e HTTP com a origem: o trecho até o servidor não tem criptografia nenhuma.",
			"Instalar um certificado na origem (o Origin CA da Cloudflare serve) e usar o modo Full (strict).")
	case "full":
		a.add("medium", "CF-SSL-MODE", "Certificado da origem não é validado (modo Full)",
			"A conexão com a origem é cifrada, mas qualquer certificado é aceito: um intermediário pode se passar pelo servidor.",
			"Usar o modo Full (strict).")
	}
	if v := s["min_tls_version"]; v == "1.0" || v == "1.1" {
		a.add("medium", "CF-MIN-TLS", "Versão mínima de TLS obsoleta: "+v,
			"A zona aceita TLS "+v+", descontinuado pela RFC 8996 e sem suporte a troca de chaves pós-quântica.",
			"Definir a versão mínima como TLS 1.2 (ou 1.3, se os clientes permitirem).")
	}
	if v, ok := s["always_use_https"]; ok && v != "on" && mode != "off" {
		a.add("medium", "CF-HTTPS-NOT-FORCED", "HTTP não é redirecionado para HTTPS",
			"\"Always Use HTTPS\" está desligado: um visitante que chega por HTTP continua em texto claro.",
			"Ligar \"Always Use HTTPS\".")
	}
	if s["hsts"] == "off" && mode != "off" {
		a.add("low", "CF-HSTS-OFF", "HSTS desativado",
			"Sem HSTS, o navegador aceita voltar para HTTP e um atacante no caminho pode remover a criptografia.",
			"Ativar o HSTS com max-age de pelo menos 6 meses, depois de confirmar que todo o site funciona em HTTPS.")
	}
	weak := map[string]string{}
	for _, c := range z.Ciphers {
		if why := weakCFCipher(c); why != "" {
			weak[c] = why
		}
	}
	if len(weak) > 0 {
		names := make([]string, 0, len(weak))
		for n, why := range weak {
			names = append(names, n+" ("+why+")")
		}
		sort.Strings(names)
		a.add("medium", "CF-WEAK-CIPHERS", fmt.Sprintf("Cifras fracas habilitadas (%d)", len(weak)),
			"A lista de cifras da zona inclui: "+strings.Join(names, "; ")+".",
			"Restringir a lista a suites ECDHE com AEAD (AES-GCM ou ChaCha20-Poly1305).")
	}
	// conexão com a origem: só faz sentido cobrar PQ se ela for cifrada
	if modes, ok := s["origin_tls_compliance_modes"]; ok && mode != "off" && mode != "flexible" && !strings.Contains(","+modes+",", ",pqh,") {
		detail := "A zona não exige troca de chaves híbrida com a origem: a Cloudflare usa X25519MLKEM768 quando a origem suporta, mas aceita troca clássica quando não suporta."
		if s["auto_origin_tls_kex"] == "off" {
			detail += " A troca de chaves automática está desligada, então a preferência pela híbrida não é ajustada pelo que a origem suporta."
		}
		a.add("low", "CF-ORIGIN-PQ", "Conexão com a origem aceita troca de chaves clássica", detail,
			"Confirmar que a origem suporta X25519MLKEM768 (varrendo-a com o comando scan) e então marcar \"Post-quantum hybrid\" em SSL/TLS > Overview > Compliance requirements.")
	}
}

func (a *Assessment) zoneCerts(certs []model.CFEdgeCert) {
	var classical, unknown []string
	pq := 0
	for _, c := range certs {
		if c.Status != "active" || c.Signature == "" {
			continue
		}
		hosts := strings.Join(c.Hosts, ", ")
		switch SigCategory(c.Signature) {
		case StatusClassical:
			classical = append(classical, c.Signature)
		case StatusPQC:
			pq++
		default:
			unknown = append(unknown, c.Signature)
		}
		if strings.Contains(strings.ToUpper(c.Signature), "SHA1") {
			a.add("medium", "CERT-WEAK-SIGNATURE", "Assinatura fraca em certificado de borda: "+c.Signature,
				"Certificado de "+hosts+": SHA-1 não resiste a colisões.", "Substituir o certificado por um assinado com SHA-256 ou superior.")
		}
		if c.ExpiresOn.IsZero() {
			continue
		}
		switch left := c.ExpiresOn.Sub(Now()); {
		case left < 0:
			a.add("medium", "CERT-EXPIRED", "Certificado de borda expirado",
				"O certificado ("+c.Type+") de "+hosts+" expirou em "+c.ExpiresOn.Format("2006-01-02")+".", "Renovar ou remover o certificado.")
		case left < 14*24*time.Hour:
			a.add("medium", "CF-CERT-EXPIRING", "Certificado de borda perto de expirar",
				"O certificado ("+c.Type+") de "+hosts+" expira em "+c.ExpiresOn.Format("2006-01-02")+". Certificados gerenciados costumam ser renovados antes disso; um atraso indica falha de validação.",
				"Verificar a renovação em SSL/TLS > Edge Certificates.")
		}
	}
	switch {
	case len(classical) > 0:
		a.AuthStatus = StatusClassical
		a.add("medium", "PQC-AUTH-CLASSICAL", "Certificados de borda com assinatura clássica",
			"Os certificados ativos usam "+strings.Join(dedup(classical), ", ")+", forjáveis por um computador quântico. O risco só se concretiza quando tal computador existir (não é retroativo).",
			"Nenhuma ação possível hoje na borda: acompanhar a oferta de certificados pós-quânticos pela Cloudflare e pelas ACs.")
	case len(unknown) > 0:
		a.AuthStatus = StatusUnknown
		a.add("info", "CERT-UNKNOWN-ALGO", "Algoritmo de certificado não reconhecido",
			"A ferramenta não reconhece: "+strings.Join(dedup(unknown), ", ")+".", "Classificar o algoritmo manualmente.")
	case pq > 0:
		a.AuthStatus = StatusPQC
	}
}
