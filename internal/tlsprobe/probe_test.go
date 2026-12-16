package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "teste.local"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"teste.local"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(t *testing.T, cfg *tls.Config) Dialer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
}

func TestProbeLocalServer(t *testing.T) {
	dial := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{selfSigned(t)},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	})
	res, err := Probe(context.Background(), dial, "teste.local", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Versions, []string{"TLS1.2", "TLS1.3"}) {
		t.Errorf("versões: %v", res.Versions)
	}
	if !slices.Contains(res.Groups, "X25519MLKEM768") || !slices.Contains(res.Groups, "x25519") || slices.Contains(res.Groups, "secp384r1") {
		t.Errorf("grupos: %v", res.Groups)
	}
	if !reflect.DeepEqual(res.Ciphers["TLS1.2"], []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}) {
		t.Errorf("suites 1.2: %v", res.Ciphers["TLS1.2"])
	}
	if len(res.Ciphers["TLS1.3"]) != 3 {
		t.Errorf("suites 1.3: %v", res.Ciphers["TLS1.3"])
	}
	if len(res.Certs) != 1 || res.Certs[0].KeyAlg != "ECDSA" || res.Certs[0].KeyBits != 256 || res.Certs[0].Subject != "CN=teste.local" {
		t.Errorf("certs: %+v", res.Certs)
	}
}

func TestProbeTLS12Only(t *testing.T) {
	dial := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{selfSigned(t)},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	res, err := Probe(context.Background(), dial, "teste.local", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Versions, []string{"TLS1.2"}) || !reflect.DeepEqual(res.Groups, []string{"secp256r1"}) {
		t.Errorf("%v %v", res.Versions, res.Groups)
	}
	if len(res.Certs) != 1 {
		t.Errorf("certs: %+v", res.Certs)
	}
}

func TestProbeNotTLS(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-x\r\n"))
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	if _, err := Probe(context.Background(), dial, "", time.Second); err == nil {
		t.Fatal("esperava erro")
	}
}

// limited deixa passar as primeiras n conexões; as seguintes ficam mudas.
func limited(t *testing.T, dial Dialer, n int32) Dialer {
	var count atomic.Int32
	return func(ctx context.Context) (net.Conn, error) {
		if count.Add(1) <= n {
			return dial(ctx)
		}
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		go io.Copy(io.Discard, b)
		return a, nil
	}
}

func TestProbeMarksIncompleteOnTimeouts(t *testing.T) {
	dial := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	res, err := Probe(context.Background(), limited(t, dial, 5), "teste.local", 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Incomplete {
		t.Fatalf("sondas com timeout deveriam marcar o resultado como incompleto: %+v", res)
	}
	full, err := Probe(context.Background(), dial, "teste.local", time.Second)
	if err != nil || full.Incomplete {
		t.Fatalf("varredura normal não deve ser incompleta: %+v %v", full, err)
	}
}

func TestProbeCancelReturnsError(t *testing.T) {
	dial := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13})
	ctx, cancel := context.WithCancel(context.Background())
	var count atomic.Int32
	counting := func(c context.Context) (net.Conn, error) {
		if count.Add(1) == 8 {
			cancel()
		}
		return dial(c)
	}
	if res, err := Probe(ctx, counting, "teste.local", time.Second); err == nil {
		t.Fatalf("cancelamento deveria devolver erro, veio %+v", res)
	}
}

func TestProbeTargetBudgetReturnsPartial(t *testing.T) {
	dial := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13})
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := Probe(ctx, limited(t, dial, 5), "teste.local", 250*time.Millisecond)
	if err != nil {
		t.Fatalf("estouro do tempo por alvo deve devolver o parcial: %v", err)
	}
	if !res.Incomplete || len(res.Versions) == 0 {
		t.Fatalf("%+v", res)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("o tempo por alvo não limitou a sonda: %v", d)
	}
}

func TestProbeCertsFromPQOnlyServer(t *testing.T) {
	dial := serve(t, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.SecP256r1MLKEM768}})
	res, err := Probe(context.Background(), dial, "teste.local", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Groups, "MLKEM1024") || !slices.Contains(res.Groups, "SecP256r1MLKEM768") || slices.Contains(res.Groups, "x25519") {
		t.Errorf("grupos: %v", res.Groups)
	}
	if len(res.Certs) != 1 {
		t.Errorf("a cadeia deve ser lida mesmo sem grupo clássico: %+v", res.Certs)
	}
}
