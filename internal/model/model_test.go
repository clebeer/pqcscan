package model

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestScanFileRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	in := ScanFile{Tool: "pqcscan", Version: "0.1.0", Start: now, End: now.Add(time.Minute), Results: []ServiceResult{
		{Target: Target{Host: "a.example", Port: 443}, IP: "192.0.2.1", Proto: "tls", TLS: &TLSResult{
			Versions: []string{"TLS1.2", "TLS1.3"}, Ciphers: map[string][]string{"TLS1.3": {"TLS_AES_128_GCM_SHA256"}},
			Groups: []string{"X25519MLKEM768"}, Certs: []CertInfo{{Subject: "CN=a", NotBefore: now, NotAfter: now, KeyAlg: "ECDSA", KeyBits: 256}},
		}},
		{Target: Target{Host: "b.example", Port: 22, Proto: "ssh"}, Proto: "ssh", SSH: &SSHResult{Banner: "SSH-2.0-x", Kex: []string{"curve25519-sha256"}}},
		{Target: Target{Host: "c.example", Port: 443}, Error: "timeout"},
	}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out ScanFile
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip diferente:\n%+v\n%+v", in, out)
	}
}

func TestAddrIPv6(t *testing.T) {
	if got := (Target{Host: "::1", Port: 443}).Addr(); got != "[::1]:443" {
		t.Fatal(got)
	}
}
