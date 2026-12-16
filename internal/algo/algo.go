// Package algo classifica algoritmos criptográficos quanto à resistência quântica.
//
// As tabelas de grupos TLS e de KEX SSH tomam como referência o pqcscan da
// Anvil Secure (https://github.com/anvilsecure/pqcutils, BSD-2-Clause).
package algo

import "strings"

type Category string

const (
	Classical Category = "classical" // assimétrico quebrável pelo algoritmo de Shor
	Hybrid    Category = "hybrid"    // clássico + pós-quântico combinados
	PQC       Category = "pqc"       // pós-quântico puro
	Symmetric Category = "symmetric" // simétrico/hash: afetado só por Grover
	Unknown   Category = "unknown"   // algoritmo não reconhecido pela ferramenta
)

type Algo struct {
	Name      string
	ID        uint16 // codepoint TLS; 0 quando não se aplica
	Kind      string // "kex" | "cipher" | "signature" | "mac" | "hostkey" | "hash" | "suite"
	Primitive string // vocabulário CycloneDX
	Category  Category
	NISTLevel int    // nível de segurança quântica NIST (0 = quebrável)
	Weak      string // motivo de fraqueza clássica; vazio se não houver
	TLS13     bool   // só para cipher suites
}

func group(name string, id uint16, cat Category, level int) Algo {
	prim := "key-agree"
	switch cat {
	case Hybrid:
		prim = "combiner"
	case PQC:
		prim = "kem"
	}
	return Algo{Name: name, ID: id, Kind: "kex", Primitive: prim, Category: cat, NISTLevel: level}
}

var tlsGroups = []Algo{
	group("X25519MLKEM768", 0x11EC, Hybrid, 3),
	group("SecP256r1MLKEM768", 0x11EB, Hybrid, 3),
	group("SecP384r1MLKEM1024", 0x11ED, Hybrid, 5),
	group("curveSM2MLKEM768", 0x11EE, Hybrid, 3),
	group("X25519Kyber768Draft00", 0x6399, Hybrid, 3),
	group("SecP256r1Kyber768Draft00", 0x639A, Hybrid, 3),
	group("MLKEM512", 0x0200, PQC, 1),
	group("MLKEM768", 0x0201, PQC, 3),
	group("MLKEM1024", 0x0202, PQC, 5),
	group("x25519", 29, Classical, 0),
	group("secp256r1", 23, Classical, 0),
	group("secp384r1", 24, Classical, 0),
	group("secp521r1", 25, Classical, 0),
	group("x448", 30, Classical, 0),
	group("brainpoolP256r1", 26, Classical, 0),
	group("brainpoolP384r1", 27, Classical, 0),
	group("brainpoolP512r1", 28, Classical, 0),
	group("brainpoolP256r1tls13", 31, Classical, 0),
	group("brainpoolP384r1tls13", 32, Classical, 0),
	group("brainpoolP512r1tls13", 33, Classical, 0),
	group("ffdhe2048", 256, Classical, 0),
	group("ffdhe3072", 257, Classical, 0),
	group("ffdhe4096", 258, Classical, 0),
	group("ffdhe6144", 259, Classical, 0),
	group("ffdhe8192", 260, Classical, 0),
}

type suite struct {
	id    uint16
	name  string
	tls13 bool
}

var tlsSuites = []suite{
	{0x1301, "TLS_AES_128_GCM_SHA256", true},
	{0x1302, "TLS_AES_256_GCM_SHA384", true},
	{0x1303, "TLS_CHACHA20_POLY1305_SHA256", true},
	{0x1304, "TLS_AES_128_CCM_SHA256", true},
	{0x1305, "TLS_AES_128_CCM_8_SHA256", true},
	{0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", false},
	{0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", false},
	{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false},
	{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", false},
	{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", false},
	{0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", false},
	{0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", false},
	{0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", false},
	{0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", false},
	{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", false},
	{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", false},
	{0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", false},
	{0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", false},
	{0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", false},
	{0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", false},
	{0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", false},
	{0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", false},
	{0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", false},
	{0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", false},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", false},
	{0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", false},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", false},
	{0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", false},
	{0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", false},
	{0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", false},
	{0xC09C, "TLS_RSA_WITH_AES_128_CCM", false},
	{0xC09D, "TLS_RSA_WITH_AES_256_CCM", false},
	{0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", false},
	{0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", false},
	{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", false},
	{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", false},
	{0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", false},
	{0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", false},
	{0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", false},
	{0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", false},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", false},
	{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", false},
	{0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", false},
	{0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", false},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA", false},
	{0x0004, "TLS_RSA_WITH_RC4_128_MD5", false},
}

// Esquemas de assinatura oferecidos no ClientHello (inclui ML-DSA).
var tlsSigSchemes = []uint16{
	0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
	0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906,
	0x0201, 0x0203,
}

var (
	groupByName = map[string]Algo{}
	groupByID   = map[uint16]Algo{}
	suiteByName = map[string]Algo{}
	suiteByID   = map[uint16]Algo{}
)

func init() {
	for _, g := range tlsGroups {
		groupByName[g.Name] = g
		groupByID[g.ID] = g
	}
	for _, s := range tlsSuites {
		a := Algo{Name: s.name, ID: s.id, Kind: "suite", Primitive: "other", Category: Symmetric, TLS13: s.tls13, Weak: suiteWeakness(s.name)}
		suiteByName[a.Name] = a
		suiteByID[a.ID] = a
	}
}

func TLSGroups() []Algo       { return append([]Algo(nil), tlsGroups...) }
func TLSSigSchemes() []uint16 { return append([]uint16(nil), tlsSigSchemes...) }
func TLS13Ciphers() []Algo    { return suites(true) }
func LegacyCiphers() []Algo   { return suites(false) }
func TLSCiphers() []Algo      { return append(suites(true), suites(false)...) }

func suites(tls13 bool) []Algo {
	var out []Algo
	for _, s := range tlsSuites {
		if s.tls13 == tls13 {
			out = append(out, suiteByID[s.id])
		}
	}
	return out
}

func LookupTLSGroup(name string) (Algo, bool)  { a, ok := groupByName[name]; return a, ok }
func LookupTLSGroupID(id uint16) (Algo, bool)  { a, ok := groupByID[id]; return a, ok }
func LookupTLSCipher(name string) (Algo, bool) { a, ok := suiteByName[name]; return a, ok }
func LookupTLSCipherID(id uint16) (Algo, bool) { a, ok := suiteByID[id]; return a, ok }

func suiteWeakness(name string) string {
	switch {
	case strings.Contains(name, "RC4"):
		return "RC4 é uma cifra quebrada"
	case strings.Contains(name, "3DES"):
		return "3DES tem bloco de 64 bits (Sweet32)"
	case strings.HasSuffix(name, "_MD5"):
		return "MAC baseado em MD5"
	case strings.Contains(name, "_CBC_") && strings.HasSuffix(name, "_SHA"):
		return "modo CBC com MAC SHA-1"
	}
	return ""
}

// SuiteAlgos decompõe uma cipher suite TLS nos algoritmos que a compõem.
func SuiteAlgos(name string) []Algo {
	body := strings.TrimPrefix(name, "TLS_")
	var out []Algo
	if kxauth, rest, ok := strings.Cut(body, "_WITH_"); ok {
		body = rest
		switch {
		case strings.HasPrefix(kxauth, "ECDHE_"):
			out = append(out, Algo{Name: "ECDHE", Kind: "kex", Primitive: "key-agree", Category: Classical})
		case strings.HasPrefix(kxauth, "DHE_"):
			out = append(out, Algo{Name: "DHE", Kind: "kex", Primitive: "key-agree", Category: Classical})
		default:
			out = append(out, Algo{Name: "RSA-KEX", Kind: "kex", Primitive: "pke", Category: Classical,
				Weak: "transporte de chave RSA não oferece sigilo futuro (forward secrecy)"})
		}
		auth := kxauth[strings.LastIndex(kxauth, "_")+1:]
		out = append(out, Algo{Name: auth, Kind: "signature", Primitive: "signature", Category: Classical})
	}
	enc, hash := body, ""
	for _, h := range []string{"SHA256", "SHA384", "SHA512", "SHA", "MD5"} {
		if strings.HasSuffix(body, "_"+h) {
			enc, hash = strings.TrimSuffix(body, "_"+h), h
			break
		}
	}
	out = append(out, symmetric(strings.ReplaceAll(enc, "_", "-")))
	if hash == "" && strings.Contains(enc, "CCM") {
		hash = "SHA256" // suites CCM do TLS 1.2 usam SHA-256 como PRF
	}
	if hash != "" {
		out = append(out, hashAlgo(hash))
	}
	return out
}

func symmetric(name string) Algo {
	u := strings.ToUpper(name)
	a := Algo{Name: name, Kind: "cipher", Category: Symmetric, Primitive: "block-cipher"}
	switch {
	case strings.Contains(u, "GCM"), strings.Contains(u, "CCM"), strings.Contains(u, "POLY1305"):
		a.Primitive = "ae"
	case strings.Contains(u, "RC4"), strings.Contains(u, "ARCFOUR"), strings.Contains(u, "CHACHA"):
		a.Primitive = "stream-cipher"
	}
	switch {
	case strings.Contains(u, "RC4"), strings.Contains(u, "ARCFOUR"):
		a.Weak = "RC4 é uma cifra quebrada"
	case strings.Contains(u, "3DES"):
		a.Weak = "3DES tem bloco de 64 bits (Sweet32)"
	case strings.Contains(u, "BLOWFISH"), strings.Contains(u, "CAST128"), u == "DES":
		a.Weak = "cifra de bloco de 64 bits obsoleta"
	case strings.Contains(u, "256"), strings.Contains(u, "CHACHA20"):
		a.NISTLevel = 5
	case strings.Contains(u, "192"):
		a.NISTLevel = 3
	case strings.Contains(u, "128"):
		a.NISTLevel = 1
	}
	return a
}

func hashAlgo(h string) Algo {
	a := Algo{Kind: "hash", Primitive: "hash", Category: Symmetric}
	switch h {
	case "SHA256":
		a.Name, a.NISTLevel = "SHA-256", 2
	case "SHA384":
		a.Name, a.NISTLevel = "SHA-384", 4
	case "SHA512":
		a.Name, a.NISTLevel = "SHA-512", 5
	case "SHA":
		a.Name, a.Weak = "SHA-1", "SHA-1 é obsoleto"
	case "MD5":
		a.Name, a.Weak = "MD5", "MD5 é quebrado"
	}
	return a
}

var pqKEM = []string{"mlkem", "ml-kem", "kyber", "sntrup", "ntruprime", "frodo", "bike", "hqc", "mceliece"}
var pqSig = []string{"mldsa", "ml-dsa", "dilithium", "falcon", "sphincs", "slh-dsa", "slhdsa", "mayo", "xmss", "lms"}
var classicalParts = []string{"x25519", "curve25519", "nistp", "ecdh", "p256", "p384", "p521", "ed25519", "ed448", "ecdsa", "rsa", "x448"}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// pqLevel estima o nível de segurança quântica NIST a partir do conjunto de
// parâmetros presente no nome do algoritmo.
func pqLevel(name string) int {
	l := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	switch {
	case containsAny(l, []string{"mldsa44", "dilithium2"}):
		return 2
	case containsAny(l, []string{"mldsa65", "dilithium3"}):
		return 3
	case containsAny(l, []string{"mldsa87", "dilithium5"}):
		return 5
	case containsAny(l, []string{"slhdsa", "sphincs"}):
		switch {
		case strings.Contains(l, "256"):
			return 5
		case strings.Contains(l, "192"):
			return 3
		}
		return 1
	case containsAny(l, []string{"1024", "1344", "l5", "6688128", "6960119", "8192128"}):
		return 5
	case containsAny(l, []string{"768", "761", "976", "l3", "460896"}):
		return 3
	}
	return 1
}

func classifyAsym(name string, pq []string) (Category, int) {
	l := strings.ToLower(name)
	if !containsAny(l, pq) {
		return Classical, 0
	}
	if containsAny(l, classicalParts) {
		return Hybrid, pqLevel(l)
	}
	return PQC, pqLevel(l)
}

// LookupSSH classifica um algoritmo anunciado no KEXINIT.
// kind: "kex" | "hostkey" | "cipher" | "mac".
func LookupSSH(kind, name string) Algo {
	l := strings.ToLower(name)
	switch kind {
	case "kex":
		cat, lvl := classifyAsym(name, pqKEM)
		a := Algo{Name: name, Kind: kind, Category: cat, NISTLevel: lvl, Primitive: "key-agree"}
		if cat == Hybrid {
			a.Primitive = "combiner"
		} else if cat == PQC {
			a.Primitive = "kem"
		}
		if strings.Contains(l, "sha1") {
			a.Weak = "troca de chaves com SHA-1"
		}
		if l == "diffie-hellman-group1-sha1" {
			a.Weak = "grupo DH de 1024 bits com SHA-1"
		}
		return a
	case "hostkey":
		cat, lvl := classifyAsym(name, pqSig)
		a := Algo{Name: name, Kind: kind, Category: cat, NISTLevel: lvl, Primitive: "signature"}
		switch {
		case l == "ssh-rsa" || strings.HasPrefix(l, "ssh-rsa-cert-v01"):
			a.Weak = "assinatura RSA com SHA-1"
		case strings.HasPrefix(l, "ssh-dss"):
			a.Weak = "DSA de 1024 bits com SHA-1"
		}
		return a
	case "cipher":
		a := symmetric(name)
		if strings.HasSuffix(l, "-cbc") && a.Weak == "" {
			a.Weak = "modo CBC no SSH (ataques de recuperação de texto)"
		}
		if l == "none" {
			a.Weak, a.NISTLevel = "sem cifragem", 0
		}
		return a
	case "mac":
		a := Algo{Name: name, Kind: kind, Category: Symmetric, Primitive: "mac"}
		switch {
		case strings.Contains(l, "md5"):
			a.Weak = "MAC baseado em MD5"
		case strings.Contains(l, "sha1"):
			a.Weak = "MAC baseado em SHA-1"
		case strings.Contains(l, "umac-64"), strings.Contains(l, "-96"):
			a.Weak = "tag de autenticação curta"
		case l == "none":
			a.Weak = "sem autenticação de mensagens"
		case strings.Contains(l, "512"):
			a.NISTLevel = 5
		case strings.Contains(l, "256"):
			a.NISTLevel = 2
		default:
			a.NISTLevel = 1
		}
		return a
	}
	return Algo{Name: name, Kind: kind, Category: Classical, Primitive: "unknown"}
}

// LookupSig classifica algoritmos de assinatura e de chave pública de
// certificados (nomes como "SHA256-RSA", "ECDSA", "ML-DSA-65").
func LookupSig(name string) Algo {
	cat, lvl := classifyAsym(name, pqSig)
	a := Algo{Name: name, Kind: "signature", Primitive: "signature", Category: cat, NISTLevel: lvl}
	u := strings.ToUpper(name)
	if name == "" || strings.HasPrefix(name, "OID ") || strings.Trim(name, "0123456789") == "" {
		// não reconhecido: não afirmamos que seja clássico nem pós-quântico
		a.Category, a.Primitive = Unknown, "unknown"
		return a
	}
	switch {
	case strings.Contains(u, "MD5"), strings.Contains(u, "MD2"):
		a.Weak = "assinatura com MD5/MD2"
	case strings.Contains(u, "SHA1"), strings.Contains(u, "SHA-1"):
		a.Weak = "assinatura com SHA-1"
	}
	return a
}
