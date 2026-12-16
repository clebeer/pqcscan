// Package report gera o relatório de exposição pós-quântica (HTML e CSV).
package report

import (
	_ "embed"
	"encoding/csv"
	"html/template"
	"io"
	"strconv"
	"strings"

	"pqcscan/internal/algo"
	"pqcscan/internal/assess"
	"pqcscan/internal/model"
)

//go:embed template.html
var tmplSrc string

var tmpl = template.Must(template.New("report").Parse(tmplSrc))

type badge struct{ Class, Label string }

var kexBadges = map[assess.Status]badge{
	assess.StatusVulnerable:  {"bad", "Vulnerável"},
	assess.StatusHybrid:      {"ok", "Híbrido"},
	assess.StatusPQC:         {"good", "PQC"},
	assess.StatusNotAssessed: {"na", "Não avaliado"},
}

var authBadges = map[assess.Status]badge{
	assess.StatusClassical:   {"warn", "Clássica"},
	assess.StatusPQC:         {"good", "PQC"},
	assess.StatusUnknown:     {"na", "Desconhecida"},
	assess.StatusNotAssessed: {"na", "Não avaliado"},
}

var sevLabels = map[string]string{"high": "Alta", "medium": "Média", "low": "Baixa", "info": "Informativa"}

var catBadges = map[algo.Category]badge{
	algo.Classical: {"warn", "clássico"},
	algo.Hybrid:    {"ok", "híbrido"},
	algo.PQC:       {"good", "PQC"},
	algo.Symmetric: {"na", "simétrico"},
	algo.Unknown:   {"na", "desconhecido"},
}

type algoView struct {
	Name  string
	Badge badge
	Weak  string
}

type algoGroup struct {
	Title string
	Algos []algoView
}

type findingView struct {
	assess.Finding
	SevLabel string
}

type serviceView struct {
	Addr, IP, Proto, Error, Banner string
	Kex, Auth                      badge
	KexStatus                      string
	Versions                       string
	Groups                         []algoGroup
	Certs                          []model.CertInfo
	Findings                       []findingView
}

type count struct {
	badge
	N   int
	Pct int
}

type view struct {
	Start, End          string
	Version             string
	Total, Assessed     int
	Kex, Auth, Severity []count
	Services            []serviceView
}

func views(names []string, f func(string) algo.Algo) []algoView {
	out := make([]algoView, 0, len(names))
	for _, n := range names {
		a := f(n)
		out = append(out, algoView{n, catBadges[a.Category], a.Weak})
	}
	return out
}

func build(s model.ScanFile) view {
	v := view{Start: s.Start.UTC().Format("2006-01-02 15:04 UTC"), End: s.End.UTC().Format("2006-01-02 15:04 UTC"),
		Version: s.Version, Total: len(s.Results)}
	kexN, authN, sevN := map[assess.Status]int{}, map[assess.Status]int{}, map[string]int{}
	for _, r := range s.Results {
		a := assess.Assess(r)
		sv := serviceView{Addr: r.Target.Addr(), IP: r.IP, Proto: strings.ToUpper(r.Proto), Error: r.Error,
			Kex: kexBadges[a.KexStatus], Auth: authBadges[a.AuthStatus], KexStatus: string(a.KexStatus)}
		kexN[a.KexStatus]++
		authN[a.AuthStatus]++
		// "avaliado" segue os cartões do resumo: teve a troca de chaves classificada
		if a.KexStatus != assess.StatusNotAssessed {
			v.Assessed++
		}
		if r.Error == "" && r.TLS == nil && r.SSH == nil {
			sv.Error = "sem resultado"
		}
		for _, f := range a.Findings {
			sevN[f.Severity]++
			sv.Findings = append(sv.Findings, findingView{f, sevLabels[f.Severity]})
		}
		if t := r.TLS; t != nil && r.Error == "" {
			sv.Versions = strings.Join(t.Versions, ", ")
			sv.Certs = t.Certs
			sv.Groups = append(sv.Groups, algoGroup{"Troca de chaves (grupos)", views(t.Groups, func(n string) algo.Algo {
				a, _ := algo.LookupTLSGroup(n)
				return a
			})})
			for _, ver := range t.Versions {
				sv.Groups = append(sv.Groups, algoGroup{"Cipher suites " + ver, views(t.Ciphers[ver], func(n string) algo.Algo {
					a, _ := algo.LookupTLSCipher(n)
					if parts := algo.SuiteAlgos(n); a.Weak == "" && len(parts) > 0 && parts[0].Name == "RSA-KEX" {
						a.Weak = parts[0].Weak
					}
					a.Category = algo.Symmetric
					return a
				})})
			}
		}
		if sh := r.SSH; sh != nil && r.Error == "" {
			sv.Banner = sh.Banner
			for _, g := range []struct {
				title, kind string
				names       []string
			}{{"Troca de chaves (KEX)", "kex", sh.Kex}, {"Chaves de host", "hostkey", sh.HostKeys}, {"Cifras", "cipher", sh.Ciphers}, {"MACs", "mac", sh.MACs}} {
				kind := g.kind
				sv.Groups = append(sv.Groups, algoGroup{g.title, views(g.names, func(n string) algo.Algo { return algo.LookupSSH(kind, n) })})
			}
		}
		v.Services = append(v.Services, sv)
	}
	pct := func(n int) int {
		if v.Total == 0 {
			return 0
		}
		return (n*100 + v.Total/2) / v.Total
	}
	for _, st := range []assess.Status{assess.StatusVulnerable, assess.StatusHybrid, assess.StatusPQC, assess.StatusNotAssessed} {
		v.Kex = append(v.Kex, count{kexBadges[st], kexN[st], pct(kexN[st])})
	}
	for _, st := range []assess.Status{assess.StatusClassical, assess.StatusPQC, assess.StatusUnknown, assess.StatusNotAssessed} {
		v.Auth = append(v.Auth, count{authBadges[st], authN[st], pct(authN[st])})
	}
	for _, sev := range []string{"high", "medium", "low", "info"} {
		v.Severity = append(v.Severity, count{badge{sev, sevLabels[sev]}, sevN[sev], 0})
	}
	return v
}

// HTML escreve o relatório autocontido (sem recursos externos).
func HTML(w io.Writer, s model.ScanFile) error { return tmpl.Execute(w, build(s)) }

// safeCell neutraliza células que planilhas interpretariam como fórmula.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV escreve um achado por linha; serviços sem achados geram uma linha
// com as colunas de achado vazias.
func CSV(w io.Writer, s model.ScanFile) error {
	cw := csv.NewWriter(w)
	rows := [][]string{{"host", "port", "ip", "protocol", "kex_status", "auth_status", "severity", "finding_id", "title", "detail", "recommendation"}}
	for _, r := range s.Results {
		a := assess.Assess(r)
		base := []string{r.Target.Host, strconv.Itoa(r.Target.Port), r.IP, r.Proto, string(a.KexStatus), string(a.AuthStatus)}
		if len(a.Findings) == 0 {
			detail := ""
			if r.Error != "" {
				detail = "erro: " + r.Error
			}
			rows = append(rows, append(base, "", "", "", detail, ""))
		}
		for _, f := range a.Findings {
			rows = append(rows, append(append([]string(nil), base...), f.Severity, f.ID, f.Title, f.Detail, f.Recommendation))
		}
	}
	for _, row := range rows {
		for i := range row {
			row[i] = safeCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
