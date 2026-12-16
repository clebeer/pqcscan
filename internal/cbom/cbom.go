// Package cbom gera um Cryptography Bill of Materials no formato CycloneDX 1.6.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"pqcscan/internal/algo"
	"pqcscan/internal/model"
)

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Services     []service    `json:"services"`
	Dependencies []dependency `json:"dependencies"`
}

type metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []toolComponent `json:"components"`
	} `json:"tools"`
}

type toolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type component struct {
	Type             string      `json:"type"`
	BOMRef           string      `json:"bom-ref"`
	Name             string      `json:"name"`
	CryptoProperties cryptoProps `json:"cryptoProperties"`
	Properties       []property  `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProps struct {
	AssetType             string      `json:"assetType"`
	AlgorithmProperties   *algProps   `json:"algorithmProperties,omitempty"`
	CertificateProperties *certProps  `json:"certificateProperties,omitempty"`
	ProtocolProperties    *protoProps `json:"protocolProperties,omitempty"`
}

type algProps struct {
	Primitive                string `json:"primitive"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

type certProps struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat"`
}

type protoProps struct {
	Type           string        `json:"type"`
	Version        string        `json:"version,omitempty"`
	CipherSuites   []cipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string      `json:"cryptoRefArray,omitempty"`
}

type cipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

type service struct {
	BOMRef    string   `json:"bom-ref"`
	Name      string   `json:"name"`
	Endpoints []string `json:"endpoints"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type gen struct {
	comps map[string]component
	deps  map[string]map[string]bool
}

func (g *gen) dep(from, to string) {
	if g.deps[from] == nil {
		g.deps[from] = map[string]bool{}
	}
	if to != "" {
		g.deps[from][to] = true
	}
}

func (g *gen) algorithm(a algo.Algo) string {
	ref := "crypto:algorithm:" + orDefault(a.Kind, "other") + ":" + a.Name
	if _, ok := g.comps[ref]; !ok {
		prim := a.Primitive
		if prim == "" {
			prim = "unknown"
		}
		c := component{Type: "cryptographic-asset", BOMRef: ref, Name: a.Name,
			CryptoProperties: cryptoProps{AssetType: "algorithm", AlgorithmProperties: &algProps{prim, a.NISTLevel}},
			Properties:       []property{{"pqcscan:category", string(a.Category)}}}
		if a.Weak != "" {
			c.Properties = append(c.Properties, property{"pqcscan:weakness", a.Weak})
		}
		g.comps[ref] = c
		g.dep(ref, "")
	}
	return ref
}

func (g *gen) certificate(c model.CertInfo) string {
	id := c.SHA256
	if id == "" {
		id = c.Serial + ":" + c.Subject
	}
	ref := "crypto:certificate:" + id
	sig, key := g.algorithm(algo.LookupSig(c.SigAlg)), g.algorithm(algo.LookupSig(c.KeyAlg))
	if _, ok := g.comps[ref]; !ok {
		name := c.Subject
		if name == "" {
			name = id
		}
		cp := &certProps{SubjectName: c.Subject, IssuerName: c.Issuer, SignatureAlgorithmRef: sig, CertificateFormat: "X.509"}
		if !c.NotBefore.IsZero() {
			cp.NotValidBefore = c.NotBefore.UTC().Format("2006-01-02T15:04:05Z")
		}
		if !c.NotAfter.IsZero() {
			cp.NotValidAfter = c.NotAfter.UTC().Format("2006-01-02T15:04:05Z")
		}
		g.comps[ref] = component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
			CryptoProperties: cryptoProps{AssetType: "certificate", CertificateProperties: cp},
			Properties: []property{
				{"pqcscan:publicKeyAlgorithm", c.KeyAlg},
				{"pqcscan:publicKeySize", fmt.Sprint(c.KeyBits)},
				{"pqcscan:serialNumber", c.Serial},
			}}
	}
	g.dep(ref, sig)
	g.dep(ref, key)
	return ref
}

// Generate produz o CBOM (JSON indentado). Alvos com erro ficam de fora.
func Generate(s model.ScanFile) ([]byte, error) {
	g := &gen{comps: map[string]component{}, deps: map[string]map[string]bool{}}
	b := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, SerialNumber: "urn:uuid:" + uuid4(),
		Components: []component{}, Services: []service{}, Dependencies: []dependency{}}
	end := s.End
	b.Metadata.Timestamp = end.UTC().Format("2006-01-02T15:04:05Z")
	b.Metadata.Tools.Components = []toolComponent{{"application", "pqcscan", orDefault(s.Version, "0.0.0")}}

	seen := map[string]bool{}
	for _, r := range s.Results {
		if r.Error != "" || (r.TLS == nil && r.SSH == nil) {
			continue
		}
		addr := r.Target.Addr()
		proto := "tls"
		if r.SSH != nil {
			proto = "ssh"
		}
		// o protocolo entra no ref: a mesma porta pode ter sido varrida
		// como tls:// e como ssh://
		svc := "service:" + proto + ":" + addr
		if seen[svc] {
			continue
		}
		seen[svc] = true
		b.Services = append(b.Services, service{BOMRef: svc, Name: addr, Endpoints: []string{proto + "://" + addr}})
		g.dep(svc, "")

		if t := r.TLS; t != nil {
			var shared []string // grupos e certificados valem para todas as versões
			for _, name := range t.Groups {
				if a, ok := algo.LookupTLSGroup(name); ok {
					shared = append(shared, g.algorithm(a))
				}
			}
			for _, c := range t.Certs {
				shared = append(shared, g.certificate(c))
			}
			for _, v := range t.Versions {
				ref := "crypto:protocol:" + addr + ":tls:" + strings.TrimPrefix(v, "TLS")
				pp := &protoProps{Type: "tls", Version: strings.TrimPrefix(v, "TLS")}
				g.dep(svc, ref)
				g.dep(ref, "")
				for _, x := range shared {
					g.dep(ref, x)
				}
				for _, name := range t.Ciphers[v] {
					cs := cipherSuite{Name: name}
					if a, ok := algo.LookupTLSCipher(name); ok {
						cs.Identifiers = []string{fmt.Sprintf("0x%02X", a.ID>>8), fmt.Sprintf("0x%02X", a.ID&0xff)}
					}
					for _, part := range algo.SuiteAlgos(name) {
						x := g.algorithm(part)
						cs.Algorithms = append(cs.Algorithms, x)
						g.dep(ref, x)
					}
					pp.CipherSuites = append(pp.CipherSuites, cs)
				}
				g.comps[ref] = component{Type: "cryptographic-asset", BOMRef: ref, Name: v + " em " + addr,
					CryptoProperties: cryptoProps{AssetType: "protocol", ProtocolProperties: pp}}
			}
		}
		if sh := r.SSH; sh != nil {
			ref := "crypto:protocol:" + addr + ":ssh"
			pp := &protoProps{Type: "ssh", Version: "2.0"}
			g.dep(svc, ref)
			g.dep(ref, "")
			for _, l := range []struct {
				kind  string
				names []string
			}{{"kex", sh.Kex}, {"hostkey", sh.HostKeys}, {"cipher", sh.Ciphers}, {"mac", sh.MACs}} {
				for _, n := range l.names {
					x := g.algorithm(algo.LookupSSH(l.kind, n))
					g.dep(ref, x)
				}
			}
			for x := range g.deps[ref] {
				pp.CryptoRefArray = append(pp.CryptoRefArray, x)
			}
			sort.Strings(pp.CryptoRefArray)
			c := component{Type: "cryptographic-asset", BOMRef: ref, Name: "SSH em " + addr,
				CryptoProperties: cryptoProps{AssetType: "protocol", ProtocolProperties: pp}}
			if sh.Banner != "" {
				c.Properties = []property{{"pqcscan:banner", sh.Banner}}
			}
			g.comps[ref] = c
		}
	}

	for _, c := range g.comps {
		b.Components = append(b.Components, c)
	}
	sort.Slice(b.Components, func(i, j int) bool { return b.Components[i].BOMRef < b.Components[j].BOMRef })
	for ref, set := range g.deps {
		d := dependency{Ref: ref}
		for x := range set {
			d.DependsOn = append(d.DependsOn, x)
		}
		sort.Strings(d.DependsOn)
		b.Dependencies = append(b.Dependencies, d)
	}
	sort.Slice(b.Dependencies, func(i, j int) bool { return b.Dependencies[i].Ref < b.Dependencies[j].Ref })
	return json.MarshalIndent(b, "", "  ")
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func uuid4() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
