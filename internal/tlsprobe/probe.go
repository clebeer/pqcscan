package tlsprobe

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"pqcscan/internal/algo"
	"pqcscan/internal/model"
)

// Dialer abre uma nova conexão com o alvo.
type Dialer func(ctx context.Context) (net.Conn, error)

var versionNames = map[uint16]string{
	VersionTLS10: "TLS1.0", VersionTLS11: "TLS1.1", VersionTLS12: "TLS1.2", VersionTLS13: "TLS1.3",
}

type prober struct {
	ctx     context.Context
	dial    Dialer
	sni     string
	timeout time.Duration
	// incomplete: alguma sonda falhou sem resposta do servidor (timeout ou
	// conexão não estabelecida), então uma ausência não é conclusiva.
	incomplete bool
}

// transient distingue "o servidor não respondeu" de "o servidor recusou".
// Fechar a conexão sem alerta (EOF/reset) é uma forma comum de recusa e não
// conta; timeout e falha ao conectar contam.
func transient(err error) bool {
	var ne net.Error
	var op *net.OpError
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) ||
		(errors.As(err, &op) && op.Op == "dial")
}

// try repete uma vez a sonda que falhou por motivo transitório e, se a falha
// persistir, marca o resultado como incompleto.
func (p *prober) try(f func() error) error {
	err := f()
	if err != nil && transient(err) && p.ctx.Err() == nil {
		if err = f(); err != nil && transient(err) && p.ctx.Err() == nil {
			p.incomplete = true
		}
	}
	return err
}

func (p *prober) conn() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
	defer cancel()
	c, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(p.timeout)
	if d, ok := p.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d // o tempo por alvo também limita cada conexão
	}
	c.SetDeadline(deadline)
	return c, nil
}

func (p *prober) hello(version uint16, ciphers, groups []uint16) (rep ServerReply, err error) {
	err = p.try(func() error { rep, err = p.helloOnce(version, ciphers, groups); return err })
	return
}

func (p *prober) flight(version uint16, ciphers, groups []uint16) (f flight12, err error) {
	err = p.try(func() error { f, err = p.flightOnce(version, ciphers, groups); return err })
	return
}

func (p *prober) helloOnce(version uint16, ciphers, groups []uint16) (ServerReply, error) {
	c, err := p.conn()
	if err != nil {
		return ServerReply{}, err
	}
	defer c.Close()
	if _, err := c.Write(BuildClientHello(HelloParams{p.sni, version, ciphers, groups})); err != nil {
		return ServerReply{}, err
	}
	return ReadServerReply(c)
}

func (p *prober) flightOnce(version uint16, ciphers, groups []uint16) (flight12, error) {
	c, err := p.conn()
	if err != nil {
		return flight12{}, err
	}
	defer c.Close()
	if _, err := c.Write(BuildClientHello(HelloParams{p.sni, version, ciphers, groups})); err != nil {
		return flight12{}, err
	}
	return readFlight12(c)
}

func ids(as []algo.Algo) []uint16 {
	out := make([]uint16, len(as))
	for i, a := range as {
		out[i] = a.ID
	}
	return out
}

func classicalGroups() []algo.Algo {
	var out []algo.Algo
	for _, g := range algo.TLSGroups() {
		if g.Category == algo.Classical {
			out = append(out, g)
		}
	}
	return out
}

// Probe enumera o que o servidor aceita. Só devolve erro se nenhuma versão
// de TLS for aceita.
func Probe(ctx context.Context, dial Dialer, serverName string, timeout time.Duration) (*model.TLSResult, error) {
	p := &prober{ctx: ctx, dial: dial, sni: serverName, timeout: timeout}
	res := &model.TLSResult{Ciphers: map[string][]string{}}
	allGroups := ids(algo.TLSGroups())
	legacyGroups := ids(classicalGroups())
	tls13 := ids(algo.TLS13Ciphers())
	legacy := ids(algo.LegacyCiphers())

	// 1. Versões, sem repetição: duas falhas de E/S antes de qualquer versão
	// aceita encerram a sonda (o alvo não fala TLS ou não responde).
	var accepted []uint16
	var firstErr error
	versionTimeout := false
	ioFailures := 0
	for _, v := range []uint16{VersionTLS13, VersionTLS12, VersionTLS11, VersionTLS10} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var rep ServerReply
		var err error
		if v == VersionTLS13 {
			rep, err = p.helloOnce(v, tls13, allGroups)
		} else {
			rep, err = p.helloOnce(v, legacy, legacyGroups)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			versionTimeout = versionTimeout || transient(err)
			if ioFailures++; ioFailures >= 2 && len(accepted) == 0 {
				return nil, firstErr
			}
			continue
		}
		if rep.Accepted() && rep.Version == v {
			accepted = append([]uint16{v}, accepted...) // ordem crescente
		}
	}
	if len(accepted) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errors.New("nenhuma versão de TLS aceita")
	}
	p.incomplete = versionTimeout
	has13 := false
	for _, v := range accepted {
		res.Versions = append(res.Versions, versionNames[v])
		has13 = has13 || v == VersionTLS13
	}

	// 2. Cipher suites por versão: oferece as restantes até o servidor recusar.
	for _, v := range accepted {
		remaining, groups := append([]uint16(nil), legacy...), legacyGroups
		if v == VersionTLS13 {
			remaining, groups = append([]uint16(nil), tls13...), allGroups
		}
		for len(remaining) > 0 && ctx.Err() == nil {
			rep, err := p.hello(v, remaining, groups)
			if err != nil || !rep.Accepted() || rep.Version != v {
				break
			}
			idx := -1
			for i, c := range remaining {
				if c == rep.Cipher {
					idx = i
				}
			}
			if idx < 0 {
				break // servidor escolheu algo que não oferecemos
			}
			remaining = append(remaining[:idx], remaining[idx+1:]...)
			if a, ok := algo.LookupTLSCipherID(rep.Cipher); ok {
				res.Ciphers[versionNames[v]] = append(res.Ciphers[versionNames[v]], a.Name)
			}
		}
	}

	// 3. Grupos: um por conexão; só conta se o servidor o selecionar.
	found := map[string]bool{}
	if has13 {
		for _, g := range algo.TLSGroups() {
			if ctx.Err() != nil {
				break
			}
			rep, err := p.hello(VersionTLS13, tls13, []uint16{g.ID})
			if err == nil && rep.Accepted() && rep.Version == VersionTLS13 && rep.Group == g.ID {
				res.Groups = append(res.Groups, g.Name)
				found[g.Name] = true
			}
		}
	}
	// Curvas aceitas em TLS <= 1.2 podem diferir das do 1.3 (p. ex. Brainpool).
	var top uint16
	for _, v := range accepted {
		if v <= VersionTLS12 {
			top = v
		}
	}
	if top != 0 {
		var ecdhe []uint16
		for _, c := range algo.LegacyCiphers() {
			if strings.HasPrefix(c.Name, "TLS_ECDHE_") {
				ecdhe = append(ecdhe, c.ID)
			}
		}
		for _, g := range classicalGroups() {
			if ctx.Err() != nil {
				break
			}
			if g.ID > 30 || found[g.Name] {
				continue // ffdhe (não identificável em TLS <= 1.2) e codepoints só do 1.3
			}
			f, err := p.flight(top, ecdhe, []uint16{g.ID})
			if err == nil && f.Reply.Accepted() && f.Curve == g.ID {
				res.Groups = append(res.Groups, g.Name)
			}
		}
	}

	// 4. Certificados.
	res.Certs = p.certs(accepted[len(accepted)-1], legacy, legacyGroups)

	// Uma varredura interrompida não pode ser gravada como se fosse completa.
	// Já o estouro do tempo por alvo devolve o que foi coletado, marcado
	// como incompleto.
	if err := ctx.Err(); err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		p.incomplete = true
	}
	res.Incomplete = p.incomplete
	return res, nil
}
