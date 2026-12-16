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
