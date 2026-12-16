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
	switch {
	case strings.HasPrefix(s, "ssh://"):
		t.Proto, s = "ssh", s[len("ssh://"):]
	case strings.HasPrefix(s, "tls://"):
		t.Proto, s = "tls", s[len("tls://"):]
	case strings.HasPrefix(s, "https://"):
		t.Proto, s = "tls", s[len("https://"):]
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
	return t, nil
}

// ReadTargets lê um alvo por linha, ignorando linhas vazias, comentários (#)
// e duplicatas.
func ReadTargets(r io.Reader) ([]model.Target, error) {
	var out []model.Target
	seen := map[model.Target]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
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
	return out, sc.Err()
}
