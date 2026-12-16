package sshprobe

import (
	"context"
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func kexInitPayload(lists ...string) []byte {
	p := append([]byte{msgKexInit}, make([]byte, 16)...)
	for i := 0; i < 10; i++ {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

func packet(payload []byte) []byte {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
	out = append(out, byte(pad))
	out = append(out, payload...)
	return append(out, make([]byte, pad)...)
}

func fakeServer(t *testing.T, data []byte) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write(data)
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(time.Second))
		c.Read(buf)
		c.Close()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

var sample = kexInitPayload(
	"mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
	"ssh-ed25519",
	"aes128-ctr", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
	"hmac-sha1", "hmac-sha2-256-etm@openssh.com",
	"none", "none")

func TestParseKexInit(t *testing.T) {
	kex, hk, ciphers, macs, err := parseKexInit(sample)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kex, []string{"mlkem768x25519-sha256", "curve25519-sha256"}) ||
		!reflect.DeepEqual(hk, []string{"ssh-ed25519"}) ||
		!reflect.DeepEqual(ciphers, []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"}) ||
		!reflect.DeepEqual(macs, []string{"hmac-sha2-256-etm@openssh.com"}) {
		t.Fatal(kex, hk, ciphers, macs)
	}
}

func TestParseKexInitTruncated(t *testing.T) {
	// as 10 listas terminam 5 bytes antes do fim (flag + reservado)
	for i := 0; i < len(sample)-5; i++ {
		if _, _, _, _, err := parseKexInit(sample[:i]); err == nil {
			t.Fatalf("truncado em %d: sem erro", i)
		}
	}
	bad := append([]byte(nil), sample...)
	binary.BigEndian.PutUint32(bad[17:], 0xffffffff)
	if _, _, _, _, err := parseKexInit(bad); err == nil {
		t.Fatal("comprimento absurdo aceito")
	}
}

func TestProbe(t *testing.T) {
	data := append([]byte("aviso legal\r\nSSH-2.0-Teste_1.0 comentário\r\n"), packet(sample)...)
	res, err := Probe(context.Background(), fakeServer(t, data), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Banner != "SSH-2.0-Teste_1.0 comentário" || len(res.Kex) != 2 || res.HostKeys[0] != "ssh-ed25519" {
		t.Fatalf("%+v", res)
	}
}

func TestProbeRejects(t *testing.T) {
	cases := map[string][]byte{
		"http":           []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"linha longa":    []byte(strings.Repeat("A", 4000)),
		"pacote enorme":  append([]byte("SSH-2.0-x\r\n"), 0x7f, 0xff, 0xff, 0xff, 4),
		"tipo errado":    append([]byte("SSH-2.0-x\r\n"), packet([]byte{1, 0, 0, 0, 0})...),
		"padding > plen": append([]byte("SSH-2.0-x\r\n"), 0, 0, 0, 4, 9, 1, 2, 3),
		"truncado":       append([]byte("SSH-2.0-x\r\n"), packet(sample)[:40]...),
	}
	for name, data := range cases {
		if _, err := Probe(context.Background(), fakeServer(t, data), 500*time.Millisecond); err == nil {
			t.Errorf("%s: esperava erro", name)
		}
	}
}

func TestProbeTimeout(t *testing.T) {
	start := time.Now()
	if _, err := Probe(context.Background(), fakeServer(t, nil), 200*time.Millisecond); err == nil {
		t.Fatal("esperava timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("demorou demais")
	}
}
