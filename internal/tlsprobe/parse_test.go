package tlsprobe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func record(typ byte, payload []byte) []byte {
	out := []byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...)
}

func serverHello(version uint16, random []byte, cipher uint16, exts []byte) []byte {
	var b builder
	b.u16(version)
	b.raw(random)
	b.vec(1, func(w *builder) { w.raw(make([]byte, 32)) })
	b.u16(cipher)
	b.u8(0)
	if exts != nil {
		b.vec(2, func(w *builder) { w.raw(exts) })
	}
	var hs builder
	hs.u8(2)
	hs.vec(3, func(w *builder) { w.raw(b.b) })
	return record(22, hs.b)
}

func ext13(group uint16, withKey bool) []byte {
	var e builder
	e.ext(43, func(w *builder) { w.u16(VersionTLS13) })
	e.ext(51, func(w *builder) {
		w.u16(group)
		if withKey {
			w.vec(2, func(w *builder) { w.raw(make([]byte, 32)) })
		}
	})
	return e.b
}

func TestReadServerReply(t *testing.T) {
	rnd := make([]byte, 32)
	cases := []struct {
		name string
		in   []byte
		want ServerReply
	}{
		{"sh13", serverHello(0x0303, rnd, 0x1301, ext13(0x11EC, true)), ServerReply{"server_hello", 0x0304, 0x1301, 0x11EC, 0}},
		{"hrr", serverHello(0x0303, hrrRandom, 0x1302, ext13(0x001D, false)), ServerReply{"hello_retry", 0x0304, 0x1302, 0x001D, 0}},
		{"sh12", serverHello(0x0303, rnd, 0xC02F, []byte{}), ServerReply{"server_hello", 0x0303, 0xC02F, 0, 0}},
		{"sh10 sem extensões", serverHello(0x0301, rnd, 0x002F, nil), ServerReply{"server_hello", 0x0301, 0x002F, 0, 0}},
		{"alert", record(21, []byte{2, 40}), ServerReply{Kind: "alert", Alert: 40}},
	}
	for _, c := range cases {
		got, err := ReadServerReply(bytes.NewReader(c.in))
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
	}
}

func TestReadServerReplyFragmented(t *testing.T) {
	full := serverHello(0x0303, hrrRandom, 0x1301, ext13(0x11EC, false))
	payload := full[5:]
	in := append(record(22, payload[:10]), record(22, payload[10:])...)
	got, err := ReadServerReply(bytes.NewReader(in))
	if err != nil || got.Group != 0x11EC || got.Kind != "hello_retry" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestReadServerReplyTruncated(t *testing.T) {
	full := serverHello(0x0303, make([]byte, 32), 0x1301, ext13(0x11EC, true))
	for i := 0; i < len(full); i++ {
		if _, err := ReadServerReply(bytes.NewReader(full[:i])); err == nil {
			t.Fatalf("truncado em %d: sem erro", i)
		}
	}
	// corpo com comprimentos internos inconsistentes
	for i := 9; i < len(full); i++ {
		mut := append([]byte(nil), full...)
		mut[i] ^= 0xff
		ReadServerReply(bytes.NewReader(mut)) // não pode dar panic
		readFlight12(bytes.NewReader(mut))
	}
}

func TestReadServerReplyGarbage(t *testing.T) {
	for i := 0; i < 200; i++ {
		junk := make([]byte, 1024)
		rand.Read(junk)
		if _, err := ReadServerReply(bytes.NewReader(junk)); err == nil {
			// só é aceitável se por acaso formar um alerta válido
			if junk[0] != 21 {
				t.Fatal("lixo aceito como ServerHello")
			}
		}
	}
	if _, err := ReadServerReply(bytes.NewReader([]byte("SSH-2.0-OpenSSH_9.9\r\n"))); err == nil {
		t.Fatal("banner SSH aceito")
	}
}

func TestBuildClientHello(t *testing.T) {
	raw := BuildClientHello(HelloParams{ServerName: "example.com", Version: VersionTLS13, Ciphers: []uint16{0x1301}, Groups: []uint16{0x11EC}})
	if raw[0] != 22 || int(binary.BigEndian.Uint16(raw[3:5])) != len(raw)-5 {
		t.Fatal("cabeçalho de registro")
	}
	hs := raw[5:]
	if hs[0] != 1 || int(hs[1])<<16|int(hs[2])<<8|int(hs[3]) != len(hs)-4 {
		t.Fatal("cabeçalho de handshake")
	}
	c := cursor{b: hs[4:]}
	if c.u16() != 0x0303 {
		t.Fatal("legacy_version")
	}
	c.take(32)
	if n := c.u8(); n != 32 {
		t.Fatal("session id", n)
	}
	c.take(32)
	if cs := c.take(int(c.u16())); !bytes.Equal(cs, []byte{0x13, 0x01}) {
		t.Fatal("ciphers")
	}
	c.take(int(c.u8()))
	exts := cursor{b: c.take(int(c.u16()))}
	if c.bad || len(c.b) != 0 {
		t.Fatal("sobras")
	}
	seen := map[uint16][]byte{}
	for len(exts.b) > 0 {
		typ := exts.u16()
		seen[typ] = exts.take(int(exts.u16()))
	}
	if exts.bad {
		t.Fatal("extensões malformadas")
	}
	for _, typ := range []uint16{0, 10, 13, 43, 51} {
		if _, ok := seen[typ]; !ok {
			t.Errorf("extensão %d ausente", typ)
		}
	}
	if !bytes.Equal(seen[10], []byte{0, 2, 0x11, 0xEC}) || !bytes.Equal(seen[51], []byte{0, 0}) {
		t.Error("supported_groups/key_share")
	}

	old := BuildClientHello(HelloParams{ServerName: "192.0.2.1", Version: VersionTLS11, Ciphers: []uint16{0x002F}})
	if binary.BigEndian.Uint16(old[9:11]) != 0x0302 {
		t.Error("versão TLS 1.1")
	}
	if bytes.Contains(old, []byte("192.0.2.1")) {
		t.Error("SNI não deve conter IP")
	}
}

func TestWarningAlertIsSkipped(t *testing.T) {
	in := append(record(21, []byte{1, 112}), serverHello(0x0303, hrrRandom, 0x1301, ext13(0x11EC, false))...)
	got, err := ReadServerReply(bytes.NewReader(in))
	if err != nil || got.Kind != "hello_retry" || got.Group != 0x11EC {
		t.Fatalf("alerta de aviso deveria ser ignorado: %+v %v", got, err)
	}
	// close_notify e alertas fatais continuam sendo recusa
	for _, a := range [][]byte{{1, 0}, {2, 112}} {
		if got, _ := ReadServerReply(bytes.NewReader(record(21, a))); got.Kind != "alert" {
			t.Errorf("%v: %+v", a, got)
		}
	}
}

func TestPQNamesFromOID(t *testing.T) {
	for oid, want := range map[string]string{"2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f", "1.3.9999.3.6": "OID 1.3.9999.3.6"} {
		var o []int
		for _, p := range bytes.Split([]byte(oid), []byte(".")) {
			n := 0
			for _, c := range p {
				n = n*10 + int(c-'0')
			}
			o = append(o, n)
		}
		if got := oidName(o); got != want {
			t.Errorf("%s: %s", oid, got)
		}
	}
}
