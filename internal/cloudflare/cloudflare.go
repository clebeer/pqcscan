// Package cloudflare lê, pela API e somente com GET, a configuração
// criptográfica das zonas de uma conta Cloudflare.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"pqcscan/internal/model"
)

const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

// cryptoSettings são os ids de /zones/{id}/settings que interessam.
var cryptoSettings = map[string]bool{
	"ssl": true, "min_tls_version": true, "tls_1_3": true, "always_use_https": true,
	"automatic_https_rewrites": true, "opportunistic_encryption": true, "0rtt": true, "tls_client_auth": true,
}

// Client só sabe ler: não há método que envie outro verbo além de GET.
type Client struct {
	BaseURL   string
	token     string
	http      *http.Client
	retryWait func(time.Duration) time.Duration // substituível nos testes
}

// New valida o token e devolve um cliente que não segue redirecionamentos.
func New(token string) (*Client, error) {
	if token == "" {
		return nil, errors.New("token da API vazio")
	}
	for _, r := range token {
		if r <= ' ' || r == 0x7f {
			return nil, errors.New("token da API inválido: contém espaço ou caractere de controle")
		}
	}
	return &Client{BaseURL: DefaultBaseURL, token: token,
		http: &http.Client{Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		retryWait: func(d time.Duration) time.Duration { return d }}, nil
}

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

// get faz um GET e decodifica result em out; devolve o total de páginas.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) (int, error) {
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "pqcscan")
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, c.clean(err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return 0, c.clean(err)
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 3 {
			wait := 2 * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(c.retryWait(wait)):
			}
			continue
		}
		var env envelope
		jerr := json.Unmarshal(body, &env)
		if resp.StatusCode/100 != 2 || jerr != nil || !env.Success {
			msg := "HTTP " + strconv.Itoa(resp.StatusCode)
			if jerr == nil && len(env.Errors) > 0 {
				msg += fmt.Sprintf(": %s (código %d)", env.Errors[0].Message, env.Errors[0].Code)
			}
			return 0, c.clean(errors.New(msg))
		}
		if out != nil && len(env.Result) > 0 {
			if err := json.Unmarshal(env.Result, out); err != nil {
				return 0, fmt.Errorf("resposta inesperada de %s: %w", path, err)
			}
		}
		return env.ResultInfo.TotalPages, nil
	}
}

// clean garante que o token nunca apareça em uma mensagem de erro.
func (c *Client) clean(err error) error {
	if strings.Contains(err.Error(), c.token) {
		return errors.New(strings.ReplaceAll(err.Error(), c.token, "***"))
	}
	return err
}

// list percorre todas as páginas de um endpoint de lista.
func list[T any](ctx context.Context, c *Client, path string, q url.Values) ([]T, error) {
	var all []T
	if q == nil {
		q = url.Values{}
	}
	q.Set("per_page", strconv.Itoa(perPage))
	for page := 1; page <= 1000; page++ {
		q.Set("page", strconv.Itoa(page))
		var part []T
		pages, err := c.get(ctx, path, q, &part)
		if err != nil {
			return all, err
		}
		all = append(all, part...)
		// sem total_pages na resposta, uma página cheia indica que há mais
		if len(part) == 0 || (pages > 0 && page >= pages) || (pages <= 0 && len(part) < perPage) {
			break
		}
	}
	return all, nil
}

const perPage = 50

type Options struct {
	Zones    []string // nomes; vazio = todas as que o token enxerga
	Progress func(done, total int, z model.CFZone)
}

type apiZone struct {
	ID      string                `json:"id"`
	Name    string                `json:"name"`
	Status  string                `json:"status"`
	Paused  bool                  `json:"paused"`
	Plan    struct{ Name string } `json:"plan"`
	Account struct{ Name string } `json:"account"`
}

// Collect lê as zonas e a configuração de cada uma. missing são os nomes
// pedidos em opt.Zones que o token não enxerga. Um erro aqui significa que
// nem a lista de zonas pôde ser lida (ou que a leitura foi cancelada).
func (c *Client) Collect(ctx context.Context, opt Options) (res model.CloudflareResult, missing []string, err error) {
	res.Zones = []model.CFZone{}
	zones, err := list[apiZone](ctx, c, "/zones", nil)
	if err != nil {
		return res, nil, fmt.Errorf("listar zonas: %w", err)
	}
	if len(opt.Zones) > 0 {
		want := map[string]bool{}
		for _, n := range opt.Zones {
			want[strings.ToLower(strings.TrimSuffix(n, "."))] = true
		}
		var keep []apiZone
		found := map[string]bool{}
		for _, z := range zones {
			// o mesmo nome pode existir em mais de uma conta: entram todas
			if n := strings.ToLower(z.Name); want[n] {
				keep = append(keep, z)
				found[n] = true
			}
		}
		for n := range want {
			if !found[n] {
				missing = append(missing, n)
			}
		}
		sort.Strings(missing)
		zones = keep
	}
	sort.Slice(zones, func(i, j int) bool {
		if zones[i].Name != zones[j].Name {
			return zones[i].Name < zones[j].Name
		}
		return zones[i].ID < zones[j].ID
	})

	res.Zones = make([]model.CFZone, len(zones))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for i, z := range zones {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out := c.zone(ctx, z)
			mu.Lock()
			res.Zones[i] = out
			done++
			if opt.Progress != nil {
				opt.Progress(done, len(zones), out)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return res, missing, ctx.Err()
}

func (c *Client) zone(ctx context.Context, z apiZone) model.CFZone {
	out := model.CFZone{ID: z.ID, Name: z.Name, Account: z.Account.Name, Plan: z.Plan.Name, Status: z.Status, Paused: z.Paused}
	base := "/zones/" + url.PathEscape(z.ID)
	fail := func(what string, err error) {
		out.Errors = append(out.Errors, what+": "+err.Error())
	}
	type setting struct {
		ID    string          `json:"id"`
		Value json.RawMessage `json:"value"`
	}

	var settings []setting
	if _, err := c.get(ctx, base+"/settings", nil, &settings); err != nil {
		fail("settings", err)
	} else {
		out.Settings = map[string]string{}
		for _, s := range settings {
			if isNull(s.Value) {
				continue // valor ausente: fica como não lido
			}
			switch {
			case cryptoSettings[s.ID]:
				out.Settings[s.ID] = scalar(s.Value)
			case s.ID == "ciphers":
				// "ciphers" e "hsts" registram que o item foi lido
				if json.Unmarshal(s.Value, &out.Ciphers) == nil {
					out.Settings["ciphers"] = "default"
					if len(out.Ciphers) > 0 {
						out.Settings["ciphers"] = "custom"
					}
				}
			case s.ID == "security_header":
				var v struct {
					STS *model.CFHSTS `json:"strict_transport_security"`
				}
				if json.Unmarshal(s.Value, &v) == nil {
					out.HSTS = v.STS
					out.Settings["hsts"] = "off"
					// max-age zero manda o navegador esquecer o HSTS
					if v.STS != nil && v.STS.Enabled && v.STS.MaxAge > 0 {
						out.Settings["hsts"] = "on"
					}
				}
			}
		}
	}
	// configurações da conexão com a origem: cada uma tem endpoint próprio
	for _, id := range []string{"origin_tls_compliance_modes", "auto_origin_tls_kex"} {
		var s setting
		if _, err := c.get(ctx, base+"/settings/"+id, nil, &s); err != nil {
			fail(id, err)
			continue
		}
		if isNull(s.Value) {
			fail(id, errors.New("resposta sem valor"))
			continue
		}
		if out.Settings == nil {
			out.Settings = map[string]string{}
		}
		out.Settings[id] = scalar(s.Value)
	}

	type pack struct {
		Type         string   `json:"type"`
		Status       string   `json:"status"`
		Authority    string   `json:"certificate_authority"`
		Hosts        []string `json:"hosts"`
		Certificates []struct {
			Signature string    `json:"signature"`
			Issuer    string    `json:"issuer"`
			ExpiresOn time.Time `json:"expires_on"`
		} `json:"certificates"`
	}
	if packs, err := list[pack](ctx, c, base+"/ssl/certificate_packs", url.Values{"status": {"all"}}); err != nil {
		fail("certificate_packs", err)
	} else {
		for _, p := range packs {
			ec := model.CFEdgeCert{Hosts: p.Hosts, Type: p.Type, Authority: p.Authority, Status: p.Status}
			if len(p.Certificates) == 0 {
				out.Certs = append(out.Certs, ec)
			}
			for _, crt := range p.Certificates {
				ec.Signature, ec.Issuer, ec.ExpiresOn = crt.Signature, crt.Issuer, crt.ExpiresOn
				out.Certs = append(out.Certs, ec)
			}
		}
	}

	var d model.CFDNSSEC
	if _, err := c.get(ctx, base+"/dnssec", nil, &d); err != nil {
		fail("dnssec", err)
	} else if d.Status == "" {
		fail("dnssec", errors.New("resposta sem estado"))
	} else {
		out.DNSSEC = &d
	}

	if recs, err := list[model.CFRecord](ctx, c, base+"/dns_records", nil); err != nil {
		fail("dns_records", err)
	} else {
		for _, r := range recs {
			if r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME" {
				out.Records = append(out.Records, r)
			}
		}
	}
	return out
}

func isNull(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null"
}

// scalar transforma o valor de uma configuração em texto: "on", "1.2",
// "pqh,fips" para listas, "" para lista vazia ou nulo.
func scalar(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return strings.Join(list, ",")
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		if b {
			return "on"
		}
		return "off"
	}
	if string(raw) == "null" {
		return ""
	}
	return string(raw)
}
