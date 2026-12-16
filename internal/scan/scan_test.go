package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"pqcscan/internal/model"
)

func TestParseTarget(t *testing.T) {
	ok := []struct {
		in   string
		want model.Target
	}{
		{"example.com", model.Target{Host: "example.com", Port: 443}},
		{"ssh://h", model.Target{Host: "h", Port: 22, Proto: "ssh"}},
		{"ssh://h:2200", model.Target{Host: "h", Port: 2200, Proto: "ssh"}},
		{"h:8443", model.Target{Host: "h", Port: 8443}},
		{"[::1]:22", model.Target{Host: "::1", Port: 22}},
		{"::1", model.Target{Host: "::1", Port: 443}},
		{"[2001:db8::1]", model.Target{Host: "2001:db8::1", Port: 443}},
		{"https://example.com/path?q=1", model.Target{Host: "example.com", Port: 443, Proto: "tls"}},
		{"  tls://10.0.0.1:993 ", model.Target{Host: "10.0.0.1", Port: 993, Proto: "tls"}},
	}
	for _, c := range ok {
		got, err := ParseTarget(c.in)
		if err != nil || got != c.want {
			t.Errorf("%q: %+v, %v", c.in, got, err)
		}
	}
	for _, in := range []string{"", "h:0", "h:99999", "h:abc", ":443", "a b", "ssh://", "user@host", "a:b:c"} {
		if _, err := ParseTarget(in); err == nil {
			t.Errorf("%q: esperava erro", in)
		}
	}
}

func TestReadTargets(t *testing.T) {
	in := "# comentário\n\nexample.com\n  h:22  # fim de linha\nexample.com\n[::1]:443\n"
	got, err := ReadTargets(strings.NewReader(in))
	if err != nil || len(got) != 3 || got[1].Port != 22 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ReadTargets(strings.NewReader("ok.example\nh:0\n")); err == nil || !strings.Contains(err.Error(), "linha 2") {
		t.Fatalf("erro deveria citar a linha: %v", err)
	}
}

func listen(t *testing.T, handle func(net.Conn)) model.Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return model.Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
}

func tlsHandler(t *testing.T) func(net.Conn) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		tls.Server(c, cfg).Handshake()
	}
}

func sshHandler(c net.Conn) {
	defer c.Close()
	p := append([]byte{20}, make([]byte, 16)...)
	for _, s := range []string{"curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	pkt := binary.BigEndian.AppendUint32(nil, uint32(len(p)+5))
	pkt = append(append(append(pkt, 4), p...), 0, 0, 0, 0)
	c.Write(append([]byte("SSH-2.0-fake\r\n"), pkt...))
	c.SetReadDeadline(time.Now().Add(time.Second))
	c.Read(make([]byte, 64))
}

func TestRunTarpitDoesNotBlockOthers(t *testing.T) {
	tarpit := listen(t, func(c net.Conn) { time.Sleep(5 * time.Second); c.Close() })
	good := listen(t, tlsHandler(t))
	closed := model.Target{Host: "127.0.0.1", Port: 1}
	start := time.Now()
	calls := 0
	out := Run(context.Background(), []model.Target{tarpit, good, closed}, Options{Concurrency: 3, Timeout: 200 * time.Millisecond},
		func(done, total int, _ model.ServiceResult) { calls++ })
	if time.Since(start) > 3*time.Second {
		t.Fatalf("demorou %v", time.Since(start))
	}
	if out.Results[0].Error == "" || out.Results[0].TLS != nil {
		t.Errorf("tarpit: %+v", out.Results[0])
	}
	if out.Results[1].TLS == nil || out.Results[1].Proto != "tls" || out.Results[1].Target != good {
		t.Errorf("bom: %+v", out.Results[1])
	}
	if out.Results[2].Error == "" {
		t.Errorf("porta fechada: %+v", out.Results[2])
	}
	if calls != 3 || out.End.Before(out.Start) || out.Tool != "pqcscan" {
		t.Errorf("metadados: %d %+v", calls, out)
	}
}

func TestRunAutoDetectSSH(t *testing.T) {
	target := listen(t, sshHandler)
	out := Run(context.Background(), []model.Target{target}, Options{Concurrency: 1, Timeout: time.Second}, nil)
	r := out.Results[0]
	if r.Proto != "ssh" || r.SSH == nil || r.SSH.Kex[0] != "curve25519-sha256" || r.Error != "" {
		t.Fatalf("%+v", r)
	}
}

func TestRunForcedProtoAndCancel(t *testing.T) {
	target := listen(t, sshHandler)
	target.Proto = "tls"
	out := Run(context.Background(), []model.Target{target}, Options{Concurrency: 1, Timeout: 300 * time.Millisecond}, nil)
	if out.Results[0].Error == "" || out.Results[0].SSH != nil {
		t.Fatalf("tls:// forçado não deveria cair para SSH: %+v", out.Results[0])
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out = Run(ctx, []model.Target{target, target}, Options{Concurrency: 1, Timeout: time.Second}, nil)
	if len(out.Results) != 2 || out.Results[1].Error == "" {
		t.Fatalf("%+v", out.Results)
	}
}

func TestRunEmpty(t *testing.T) {
	if out := Run(context.Background(), nil, Options{}, nil); len(out.Results) != 0 {
		t.Fatal(out)
	}
}

func TestTargetFileEdgeCases(t *testing.T) {
	got, err := ReadTargets(strings.NewReader("\xef\xbb\xbfExample.COM\nexample.com:443\nHTTPS://Outro.example/x\n"))
	if err != nil || len(got) != 2 || got[0].Host != "example.com" || got[1].Host != "outro.example" || got[1].Proto != "tls" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseTarget("http://x"); err == nil || !strings.Contains(err.Error(), "esquema") {
		t.Fatalf("http:// deveria dar erro de esquema: %v", err)
	}
	long := "ok.example\n" + strings.Repeat("a", 2<<20) + "\n"
	if _, err := ReadTargets(strings.NewReader(long)); err == nil || !strings.Contains(err.Error(), "linha 2") {
		t.Fatalf("linha longa deveria citar a linha: %v", err)
	}
}

func TestRunTargetBudget(t *testing.T) {
	tarpit := listen(t, func(c net.Conn) { time.Sleep(5 * time.Second); c.Close() })
	start := time.Now()
	out := Run(context.Background(), []model.Target{tarpit}, Options{Concurrency: 1, Timeout: 2 * time.Second, TargetTimeout: 300 * time.Millisecond}, nil)
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("o tempo por alvo não foi respeitado: %v", d)
	}
	if out.Results[0].Error != "tempo limite do alvo excedido" {
		t.Fatalf("%+v", out.Results[0])
	}
}
