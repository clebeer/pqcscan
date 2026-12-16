// Package tlsprobe enumera versões, cipher suites, grupos de troca de chaves
// e certificados de um servidor TLS usando apenas o início do handshake.
package tlsprobe

import (
	"crypto/rand"
	"encoding/binary"
	"net"

	"pqcscan/internal/algo"
)

const (
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// HelloParams descreve um ClientHello de sondagem.
type HelloParams struct {
	ServerName string
	Version    uint16 // versão máxima oferecida (e a única, no caso do TLS 1.3)
	Ciphers    []uint16
	Groups     []uint16
}

type builder struct{ b []byte }

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *builder) raw(p []byte) { w.b = append(w.b, p...) }

// vec escreve um vetor com prefixo de comprimento de n bytes (1, 2 ou 3).
func (w *builder) vec(n int, f func(*builder)) {
	var inner builder
	f(&inner)
	l := len(inner.b)
	for i := n - 1; i >= 0; i-- {
		w.b = append(w.b, byte(l>>(8*i)))
	}
	w.b = append(w.b, inner.b...)
}

func (w *builder) ext(typ uint16, f func(*builder)) {
	w.u16(typ)
	w.vec(2, f)
}

// BuildClientHello devolve um registro TLS contendo o ClientHello.
//
// Para o TLS 1.3 a extensão key_share vai vazia de propósito: um servidor que
// aceite algum dos grupos oferecidos responde com HelloRetryRequest indicando
// o grupo escolhido, o que basta para a sondagem sem gerar chaves.
func BuildClientHello(p HelloParams) []byte {
	var body builder
	legacy := p.Version
	if legacy > VersionTLS12 {
		legacy = VersionTLS12
	}
	body.u16(legacy)
	random := make([]byte, 32)
	rand.Read(random)
	body.raw(random)
	body.vec(1, func(w *builder) {
		if p.Version >= VersionTLS13 {
			sid := make([]byte, 32)
			rand.Read(sid)
			w.raw(sid)
		}
	})
	body.vec(2, func(w *builder) {
		for _, c := range p.Ciphers {
			w.u16(c)
		}
	})
	body.vec(1, func(w *builder) { w.u8(0) }) // compressão: null
	body.vec(2, func(exts *builder) {
		if p.ServerName != "" && net.ParseIP(p.ServerName) == nil {
			exts.ext(0, func(w *builder) {
				w.vec(2, func(w *builder) {
					w.u8(0)
					w.vec(2, func(w *builder) { w.raw([]byte(p.ServerName)) })
				})
			})
		}
		exts.ext(10, func(w *builder) {
			w.vec(2, func(w *builder) {
				for _, g := range p.Groups {
					w.u16(g)
				}
			})
		})
		exts.ext(11, func(w *builder) { w.vec(1, func(w *builder) { w.u8(0) }) })
		exts.ext(13, func(w *builder) {
			w.vec(2, func(w *builder) {
				for _, s := range algo.TLSSigSchemes() {
					w.u16(s)
				}
			})
		})
		exts.ext(0xff01, func(w *builder) { w.u8(0) }) // renegotiation_info
		if p.Version >= VersionTLS13 {
			exts.ext(43, func(w *builder) { w.vec(1, func(w *builder) { w.u16(VersionTLS13) }) })
			exts.ext(45, func(w *builder) { w.vec(1, func(w *builder) { w.u8(1) }) })
			exts.ext(51, func(w *builder) { w.vec(2, func(*builder) {}) })
		}
	})

	var hs builder
	hs.u8(1) // client_hello
	hs.vec(3, func(w *builder) { w.raw(body.b) })

	var rec builder
	rec.u8(22)
	rec.u16(VersionTLS10)
	rec.vec(2, func(w *builder) { w.raw(hs.b) })
	return rec.b
}
