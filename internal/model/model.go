// Package model define o formato do arquivo de varredura (scan.json).
package model

import (
	"net"
	"strconv"
	"time"
)

// Target é um serviço a varrer. Proto vazio significa detecção automática.
type Target struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Proto string `json:"proto,omitempty"` // "", "tls", "ssh"
}

// Addr devolve host:porta, com colchetes para IPv6.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

type ScanFile struct {
	Tool    string          `json:"tool"`
	Version string          `json:"version"`
	Start   time.Time       `json:"start"`
	End     time.Time       `json:"end"`
	Results []ServiceResult `json:"results"`
	// Cloudflare traz a configuração lida pela API (subcomando cloudflare).
	Cloudflare *CloudflareResult `json:"cloudflare,omitempty"`
}

type ServiceResult struct {
	Target Target     `json:"target"`
	IP     string     `json:"ip,omitempty"`
	Proto  string     `json:"proto,omitempty"` // "tls" | "ssh" | ""
	Error  string     `json:"error,omitempty"`
	TLS    *TLSResult `json:"tls,omitempty"`
	SSH    *SSHResult `json:"ssh,omitempty"`
}

type TLSResult struct {
	Versions []string            `json:"versions"` // "TLS1.0".."TLS1.3", ordem crescente
	Ciphers  map[string][]string `json:"ciphers"`  // versão -> nomes IANA aceitos
	Groups   []string            `json:"groups"`   // grupos de troca de chaves aceitos
	Certs    []CertInfo          `json:"certs"`    // folha primeiro
	// Incomplete indica que alguma sonda falhou por timeout ou conexão
	// recusada: a ausência de um algoritmo nas listas não é conclusiva.
	Incomplete bool `json:"incomplete,omitempty"`
}

type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SigAlg    string    `json:"sig_alg"`
	KeyAlg    string    `json:"key_alg"`
	KeyBits   int       `json:"key_bits"`
	SHA256    string    `json:"sha256"`
}

type SSHResult struct {
	Banner   string   `json:"banner"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"host_keys"`
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
}

// CloudflareResult é a configuração criptográfica das zonas de uma conta,
// como a API a devolve: estado configurado, não observado na rede.
type CloudflareResult struct {
	Zones []CFZone `json:"zones"`
}

type CFZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account string `json:"account,omitempty"`
	Plan    string `json:"plan,omitempty"`
	Status  string `json:"status,omitempty"`
	Paused  bool   `json:"paused,omitempty"`
	// Settings guarda só as configurações de criptografia, pelo id da API
	// (ssl, min_tls_version, tls_1_3...). Ausente = não foi lida.
	Settings map[string]string `json:"settings,omitempty"`
	Ciphers  []string          `json:"ciphers,omitempty"` // vazio = padrão da Cloudflare
	HSTS     *CFHSTS           `json:"hsts,omitempty"`
	Certs    []CFEdgeCert      `json:"certs,omitempty"`
	DNSSEC   *CFDNSSEC         `json:"dnssec,omitempty"`
	Records  []CFRecord        `json:"records,omitempty"` // só A, AAAA e CNAME
	// Errors lista os endpoints que não puderam ser lidos.
	Errors []string `json:"errors,omitempty"`
}

type CFHSTS struct {
	Enabled           bool `json:"enabled"`
	MaxAge            int  `json:"max_age"`
	IncludeSubdomains bool `json:"include_subdomains"`
	Preload           bool `json:"preload"`
}

type CFEdgeCert struct {
	Hosts     []string  `json:"hosts"`
	Type      string    `json:"type"`      // universal, advanced, custom...
	Authority string    `json:"authority"` // AC do pacote
	Status    string    `json:"status"`
	Signature string    `json:"signature,omitempty"` // p. ex. ECDSAWithSHA256
	Issuer    string    `json:"issuer,omitempty"`
	ExpiresOn time.Time `json:"expires_on,omitzero"`
}

type CFDNSSEC struct {
	Status          string `json:"status"`
	Algorithm       string `json:"algorithm,omitempty"` // número IANA, p. ex. "13"
	DigestAlgorithm string `json:"digest_algorithm,omitempty"`
}

type CFRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}
