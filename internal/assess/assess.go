// Package assess transforma os fatos coletados em uma avaliação de exposição
// pós-quântica por serviço.
package assess

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"pqcscan/internal/algo"
	"pqcscan/internal/model"
)

type Status string

const (
	StatusPQC         Status = "pqc"
	StatusHybrid      Status = "hybrid"
	StatusVulnerable  Status = "vulnerable"
	StatusClassical   Status = "classical"
	StatusNotAssessed Status = "not_assessed"
)

type Finding struct {
	Severity       string `json:"severity"` // "high" | "medium" | "low" | "info"
	ID             string `json:"id"`
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
}

type Assessment struct {
	KexStatus  Status    // pqc | hybrid | vulnerable | not_assessed
	AuthStatus Status    // pqc | classical | not_assessed
	Findings   []Finding // ordenados por severidade
}

var sevRank = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// Now é substituível nos testes.
var Now = time.Now

// Assess avalia um serviço. Resultados com erro ficam como "não avaliado".
func Assess(r model.ServiceResult) Assessment {
	a := Assessment{KexStatus: StatusNotAssessed, AuthStatus: StatusNotAssessed}
	switch {
	case r.Error != "":
	case r.TLS != nil:
		assessTLS(r.TLS, &a)
	case r.SSH != nil:
		assessSSH(r.SSH, &a)
	}
	sort.SliceStable(a.Findings, func(i, j int) bool { return sevRank[a.Findings[i].Severity] < sevRank[a.Findings[j].Severity] })
	return a
}

func (a *Assessment) add(sev, id, title, detail, rec string) {
	a.Findings = append(a.Findings, Finding{sev, id, title, detail, rec})
}

// kex resume uma lista de algoritmos de troca de chaves.
func (a *Assessment) kex(algos []algo.Algo, recNone, recClassical string) {
	var pq, hybrid, classical []string
	for _, x := range algos {
		switch x.Category {
		case algo.PQC:
			pq = append(pq, x.Name)
		case algo.Hybrid:
			hybrid = append(hybrid, x.Name)
		default:
			classical = append(classical, x.Name)
		}
	}
	switch {
	case len(pq) > 0:
		a.KexStatus = StatusPQC
	case len(hybrid) > 0:
		a.KexStatus = StatusHybrid
	default:
		a.KexStatus = StatusVulnerable
		detail := "Nenhuma troca de chaves híbrida ou pós-quântica é aceita."
		if len(classical) > 0 {
			detail += " Aceitas: " + strings.Join(classical, ", ") + "."
		}
		a.add("high", "PQC-KEX-NONE", "Troca de chaves vulnerável a \"colher agora, decifrar depois\"",
			detail+" O tráfego capturado hoje poderá ser decifrado por um computador quântico no futuro.", recNone)
		return
	}
	if len(classical) > 0 {
		a.add("low", "PQC-KEX-CLASSICAL-ALLOWED", "Troca de chaves clássica ainda aceita",
			"O servidor oferece troca resistente a quântica, mas clientes que não a suportam negociam: "+strings.Join(classical, ", ")+".",
			recClassical)
	}
}

func assessTLS(t *model.TLSResult, a *Assessment) {
	var groups []algo.Algo
	for _, g := range t.Groups {
		if x, ok := algo.LookupTLSGroup(g); ok {
			groups = append(groups, x)
		}
	}
	has := func(v string) bool {
		for _, x := range t.Versions {
			if x == v {
				return true
			}
		}
		return false
	}
	resistant := false
	for _, g := range groups {
		resistant = resistant || g.Category != algo.Classical
	}
	if t.Incomplete {
		a.add("medium", "SCAN-INCOMPLETE", "Varredura incompleta",
			"Parte das sondas ficou sem resposta (timeout ou conexão recusada), possivelmente por limitação de taxa. As listas de algoritmos podem estar incompletas.",
			"Repetir a varredura deste alvo com --concurrency menor ou --timeout maior.")
	}
	if t.Incomplete && !resistant {
		// não dá para afirmar que o servidor não aceita troca pós-quântica
		a.KexStatus = StatusNotAssessed
	} else {
		a.kexTLS(groups)
	}
	a.restTLS(t, has)
}

func (a *Assessment) kexTLS(groups []algo.Algo) {
	a.kex(groups,
		"Habilitar o grupo híbrido X25519MLKEM768 (exige TLS 1.3 e biblioteca recente, p. ex. OpenSSL 3.5+).",
		"Planejar a retirada dos grupos clássicos quando a base de clientes suportar X25519MLKEM768.")
}

func (a *Assessment) restTLS(t *model.TLSResult, has func(string) bool) {
	for _, v := range []string{"TLS1.0", "TLS1.1"} {
		if has(v) {
			a.add("high", "TLS-LEGACY-VERSION", "Versão obsoleta de TLS aceita: "+v,
				v+" foi descontinuado pela RFC 8996 e tem fraquezas conhecidas.", "Desabilitar "+v+".")
		}
	}
	if !has("TLS1.3") {
		a.add("medium", "TLS-NO-13", "TLS 1.3 não suportado",
			"As trocas de chaves pós-quânticas padronizadas só existem no TLS 1.3.",
			"Habilitar TLS 1.3; é pré-requisito para a migração pós-quântica.")
	}

	weak := map[string]string{}
	for _, list := range t.Ciphers {
		for _, name := range list {
			if c, ok := algo.LookupTLSCipher(name); ok && c.Weak != "" {
				weak[name] = c.Weak
			} else if parts := algo.SuiteAlgos(name); len(parts) > 0 && parts[0].Name == "RSA-KEX" {
				weak[name] = parts[0].Weak
			}
		}
	}
	a.weak(weak, "as cipher suites")

	if len(t.Certs) == 0 {
		return
	}
	leaf := t.Certs[0]
	key, sig := algo.LookupSig(leaf.KeyAlg), algo.LookupSig(leaf.SigAlg)
	if key.Category == algo.Classical {
		a.AuthStatus = StatusClassical
		a.add("medium", "PQC-AUTH-CLASSICAL", "Autenticação com algoritmo clássico",
			fmt.Sprintf("O certificado usa chave %s e assinatura %s, forjáveis por um computador quântico. O risco só se concretiza quando tal computador existir (não é retroativo).", leaf.KeyAlg, leaf.SigAlg),
			"Acompanhar a oferta de certificados ML-DSA pela sua AC e incluir a troca no plano de migração.")
	} else {
		a.AuthStatus = StatusPQC
	}
	if leaf.KeyAlg == "RSA" && leaf.KeyBits > 0 && leaf.KeyBits < 2048 {
		a.add("high", "CERT-RSA-SHORT", "Chave RSA curta no certificado",
			fmt.Sprintf("Chave RSA de %d bits; o mínimo aceitável hoje é 2048.", leaf.KeyBits), "Reemitir o certificado com chave de 2048 bits ou mais (ou ECDSA).")
	}
	if sig.Weak != "" {
		a.add("medium", "CERT-WEAK-SIGNATURE", "Assinatura fraca no certificado: "+leaf.SigAlg, "Certificado: "+sig.Weak+".", "Reemitir o certificado com SHA-256 ou superior.")
	}
	if !leaf.NotAfter.IsZero() && leaf.NotAfter.Before(Now()) {
		a.add("medium", "CERT-EXPIRED", "Certificado expirado",
			"Expirou em "+leaf.NotAfter.Format("2006-01-02")+".", "Renovar o certificado.")
	}
}

func assessSSH(s *model.SSHResult, a *Assessment) {
	if len(s.Kex) == 0 {
		a.add("high", "SSH-NO-KEXINIT", "Servidor SSH sem negociação SSH-2",
			"Identificação: "+s.Banner+". Não foi possível ler os algoritmos; pode ser SSH-1, que é obsoleto.", "Atualizar o servidor para SSH-2.")
		return
	}
	var kex []algo.Algo
	weak := map[string]string{}
	note := func(kind string, names []string) (out []algo.Algo) {
		for _, n := range names {
			x := algo.LookupSSH(kind, n)
			out = append(out, x)
			if x.Weak != "" {
				weak[n] = x.Weak
			}
		}
		return
	}
	kex = note("kex", s.Kex)
	hostKeys := note("hostkey", s.HostKeys)
	note("cipher", s.Ciphers)
	note("mac", s.MACs)

	a.kex(kex,
		"Atualizar para OpenSSH 9.9+ e habilitar mlkem768x25519-sha256 (ou sntrup761x25519-sha512, disponível desde o 8.5).",
		"Restringir KexAlgorithms às opções híbridas quando todos os clientes as suportarem.")

	if len(hostKeys) > 0 {
		a.AuthStatus = StatusPQC
		var names []string
		for _, h := range hostKeys {
			if h.Category == algo.Classical {
				a.AuthStatus = StatusClassical
				names = append(names, h.Name)
			}
		}
		if a.AuthStatus == StatusClassical {
			a.add("medium", "PQC-AUTH-CLASSICAL", "Autenticação com algoritmo clássico",
				"Chaves de host: "+strings.Join(names, ", ")+". Forjáveis por um computador quântico; o risco não é retroativo.",
				"Acompanhar o suporte a chaves de host pós-quânticas (ML-DSA) no OpenSSH e incluir a troca no plano de migração.")
		}
	}
	a.weak(weak, "os algoritmos SSH")
}

// weak consolida os algoritmos fracos de um serviço em um único achado,
// para que a lista de achados continue legível.
func (a *Assessment) weak(weak map[string]string, what string) {
	if len(weak) == 0 {
		return
	}
	names := make([]string, 0, len(weak))
	for n := range weak {
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]string, len(names))
	for i, n := range names {
		items[i] = n + " (" + weak[n] + ")"
	}
	a.add("medium", "CRYPTO-WEAK-ALGO", fmt.Sprintf("Algoritmos fracos aceitos (%d)", len(names)),
		"O servidor aceita "+what+": "+strings.Join(items, "; ")+".", "Desabilitar: "+strings.Join(names, ", ")+".")
}
