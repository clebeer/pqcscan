// Package scan lê a lista de alvos e coordena as sondas.
package scan

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"pqcscan/internal/model"
)

// ParseTarget aceita "host", "host:porta", "[ipv6]:porta", IPv6 puro e os
// prefixos tls://, https:// e ssh://. Sem porta: 443 (22 com ssh://).
func ParseTarget(s string) (model.Target, error) {
	var t model.Target
	orig := s
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		switch scheme := strings.ToLower(s[:i]); scheme {
		case "ssh":
			t.Proto = "ssh"
		case "tls", "https":
			t.Proto = "tls"
		default:
			return t, fmt.Errorf("esquema %q não suportado em %q (use tls:// ou ssh://)", scheme, orig)
		}
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	t.Port = 443
	if t.Proto == "ssh" {
		t.Port = 22
	}
	switch {
	case s == "":
		return t, fmt.Errorf("alvo vazio: %q", orig)
	case net.ParseIP(s) != nil:
		t.Host = s
	case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
		t.Host = s[1 : len(s)-1]
	default:
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			if strings.Contains(s, ":") {
				return t, fmt.Errorf("alvo inválido: %q", orig)
			}
			t.Host = s
			break
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return t, fmt.Errorf("porta inválida em %q", orig)
		}
		t.Host, t.Port = host, n
	}
	if t.Host == "" || strings.ContainsAny(t.Host, " \t@") {
		return t, fmt.Errorf("host inválido em %q", orig)
	}
	t.Host = strings.ToLower(t.Host) // nomes DNS não diferenciam maiúsculas
	return t, nil
}

// ReadTargets lê um alvo por linha, ignorando linhas vazias, comentários (#)
// e duplicatas.
func ReadTargets(r io.Reader) ([]model.Target, error) {
	var out []model.Target
	seen := map[model.Target]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	n := 1
	for ; sc.Scan(); n++ {
		line := sc.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // BOM de editores Windows
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		t, err := ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("linha %d: %w", n, err)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("linha %d: %w", n, err)
	}
	return out, nil
}
