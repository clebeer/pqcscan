package algo

import "testing"

func TestGroups(t *testing.T) {
	g, ok := LookupTLSGroup("X25519MLKEM768")
	if !ok || g.ID != 0x11EC || g.Category != Hybrid || g.NISTLevel != 3 {
		t.Fatalf("%+v", g)
	}
	g, _ = LookupTLSGroup("x25519")
	if g.Category != Classical || g.NISTLevel != 0 || g.ID != 29 {
		t.Fatalf("%+v", g)
	}
	g, _ = LookupTLSGroup("MLKEM1024")
	if g.Category != PQC || g.NISTLevel != 5 || g.Primitive != "kem" {
		t.Fatalf("%+v", g)
	}
	if _, ok := LookupTLSGroup("nada"); ok {
		t.Fatal("grupo inexistente encontrado")
	}
}

func TestNoDuplicateIDs(t *testing.T) {
	seen := map[uint16]string{}
	for _, g := range TLSGroups() {
		if o, dup := seen[g.ID]; dup {
			t.Errorf("grupo %s duplica id de %s", g.Name, o)
		}
		seen[g.ID] = g.Name
	}
	seen = map[uint16]string{}
	names := map[string]bool{}
	for _, c := range TLSCiphers() {
		if o, dup := seen[c.ID]; dup {
			t.Errorf("suite %s duplica id de %s", c.Name, o)
		}
		if names[c.Name] {
			t.Errorf("nome duplicado %s", c.Name)
		}
		seen[c.ID], names[c.Name] = c.Name, true
	}
	if len(TLS13Ciphers()) != 5 {
		t.Fatal(len(TLS13Ciphers()))
	}
}

func TestSSH(t *testing.T) {
	cases := []struct {
		kind, name string
		cat        Category
		weak       bool
	}{
		{"kex", "mlkem768x25519-sha256", Hybrid, false},
		{"kex", "sntrup761x25519-sha512@openssh.com", Hybrid, false},
		{"kex", "curve25519-sha256", Classical, false},
		{"kex", "inexistente", Classical, false},
		{"kex", "diffie-hellman-group14-sha1", Classical, true},
		{"kex", "mlkem768-sha256", PQC, false},
		{"hostkey", "ssh-rsa", Classical, true},
		{"hostkey", "rsa-sha2-512", Classical, false},
		{"hostkey", "ssh-ed25519", Classical, false},
		{"hostkey", "ssh-mldsa65", PQC, false},
		{"cipher", "aes128-cbc", Symmetric, true},
		{"cipher", "chacha20-poly1305@openssh.com", Symmetric, false},
		{"mac", "hmac-sha1", Symmetric, true},
		{"mac", "hmac-sha2-256-etm@openssh.com", Symmetric, false},
	}
	for _, c := range cases {
		a := LookupSSH(c.kind, c.name)
		if a.Category != c.cat || (a.Weak != "") != c.weak {
			t.Errorf("%s/%s: %+v", c.kind, c.name, a)
		}
	}
	if LookupSSH("kex", "mlkem768x25519-sha256").NISTLevel != 3 {
		t.Error("nível do mlkem768")
	}
}

func TestSuites(t *testing.T) {
	c, _ := LookupTLSCipher("TLS_RSA_WITH_RC4_128_SHA")
	if c.Weak == "" {
		t.Error("RC4 deveria ser fraca")
	}
	c, _ = LookupTLSCipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	if c.Weak != "" || c.ID != 0xC02F {
		t.Errorf("%+v", c)
	}
	parts := SuiteAlgos("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	got := ""
	for _, p := range parts {
		got += p.Name + ","
	}
	if got != "ECDHE,RSA,AES-128-GCM,SHA-256," {
		t.Error(got)
	}
	parts = SuiteAlgos("TLS_AES_256_GCM_SHA384")
	if len(parts) != 2 || parts[0].Name != "AES-256-GCM" || parts[0].NISTLevel != 5 || parts[0].Primitive != "ae" {
		t.Errorf("%+v", parts)
	}
	if SuiteAlgos("TLS_RSA_WITH_AES_128_CBC_SHA")[0].Name != "RSA-KEX" {
		t.Error("RSA-KEX")
	}
}

func TestSig(t *testing.T) {
	if a := LookupSig("SHA1-RSA"); a.Weak == "" || a.Category != Classical {
		t.Errorf("%+v", a)
	}
	if a := LookupSig("ML-DSA-65"); a.Category != PQC || a.NISTLevel != 3 {
		t.Errorf("%+v", a)
	}
	if a := LookupSig("ECDSA-SHA256"); a.Weak != "" || a.Category != Classical {
		t.Errorf("%+v", a)
	}
}
