package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	maxRecord    = 16384 + 2048
	maxHandshake = 1 << 18
)

// AlertError é um alerta TLS enviado pelo servidor.
type AlertError struct{ Level, Desc uint8 }

func (a AlertError) Error() string { return fmt.Sprintf("alerta TLS %d", a.Desc) }

var errNotTLS = errors.New("resposta não é TLS")

// hsReader remonta mensagens de handshake a partir de registros TLS.
type hsReader struct {
	r   io.Reader
	buf []byte
}

func (h *hsReader) fill() error {
	var hdr [5]byte
	if _, err := io.ReadFull(h.r, hdr[:]); err != nil {
		return err
	}
	typ, n := hdr[0], int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || hdr[2] > 4 || n == 0 || n > maxRecord {
		return errNotTLS
	}
	rec := make([]byte, n)
	if _, err := io.ReadFull(h.r, rec); err != nil {
		return err
	}
	switch typ {
	case 21:
		if n != 2 {
			return errNotTLS
		}
		if rec[0] == 1 && rec[1] != 0 {
			return nil // alerta de aviso (p. ex. unrecognized_name): o handshake segue
		}
		return AlertError{rec[0], rec[1]}
	case 22:
		h.buf = append(h.buf, rec...)
		return nil
	case 20: // change_cipher_spec de compatibilidade
		return nil
	}
	return errNotTLS
}

func (h *hsReader) next() (typ byte, body []byte, err error) {
	for len(h.buf) < 4 {
		if err = h.fill(); err != nil {
			return
		}
	}
	n := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
	if n > maxHandshake {
		return 0, nil, errNotTLS
	}
	for len(h.buf) < 4+n {
		if err = h.fill(); err != nil {
			return
		}
	}
	typ, body = h.buf[0], h.buf[4:4+n]
	h.buf = h.buf[4+n:]
	return
}

// ServerReply resume a primeira resposta do servidor a um ClientHello.
type ServerReply struct {
	Kind    string // "server_hello" | "hello_retry" | "alert"
	Version uint16 // versão negociada
	Cipher  uint16
	Group   uint16 // grupo da extensão key_share; 0 se ausente
	Alert   uint8
}

// Accepted indica que o servidor seguiu com o handshake.
func (r ServerReply) Accepted() bool { return r.Kind == "server_hello" || r.Kind == "hello_retry" }

// random fixo que identifica um HelloRetryRequest (RFC 8446, seção 4.1.3).
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ReadServerReply lê a primeira mensagem do servidor. Um alerta é devolvido
// como resposta (Kind "alert"), não como erro.
func ReadServerReply(r io.Reader) (ServerReply, error) {
	return readReply(&hsReader{r: r})
}

func readReply(h *hsReader) (ServerReply, error) {
	typ, body, err := h.next()
	var alert AlertError
	if errors.As(err, &alert) {
		return ServerReply{Kind: "alert", Alert: alert.Desc}, nil
	}
	if err != nil {
		return ServerReply{}, err
	}
	if typ != 2 {
		return ServerReply{}, errNotTLS
	}
	return parseServerHello(body)
}

type cursor struct {
	b   []byte
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b) {
		c.bad = true
		return nil
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}
func (c *cursor) u8() uint8 {
	if p := c.take(1); p != nil {
		return p[0]
	}
	return 0
}
func (c *cursor) u16() uint16 {
	if p := c.take(2); p != nil {
		return binary.BigEndian.Uint16(p)
	}
	return 0
}

func parseServerHello(body []byte) (ServerReply, error) {
	c := cursor{b: body}
	rep := ServerReply{Kind: "server_hello"}
	rep.Version = c.u16()
	if bytes.Equal(c.take(32), hrrRandom) {
		rep.Kind = "hello_retry"
	}
	c.take(int(c.u8())) // session id
	rep.Cipher = c.u16()
	c.u8() // compressão
	if c.bad {
		return ServerReply{}, errNotTLS
	}
	if len(c.b) == 0 {
		return rep, nil // sem extensões (TLS antigo)
	}
	exts := cursor{b: c.take(int(c.u16()))}
	if c.bad {
		return ServerReply{}, errNotTLS
	}
	for len(exts.b) > 0 {
		typ := exts.u16()
		data := cursor{b: exts.take(int(exts.u16()))}
		if exts.bad {
			return ServerReply{}, errNotTLS
		}
		switch typ {
		case 43:
			rep.Version = data.u16()
		case 51:
			rep.Group = data.u16()
		}
		if data.bad {
			return ServerReply{}, errNotTLS
		}
	}
	return rep, nil
}

// flight12 é o primeiro voo do servidor em TLS <= 1.2.
type flight12 struct {
	Reply ServerReply
	Certs [][]byte // DER, folha primeiro
	Curve uint16   // curva nomeada do ServerKeyExchange ECDHE; 0 se ausente
}

func readFlight12(r io.Reader) (flight12, error) {
	h := &hsReader{r: r}
	var f flight12
	var err error
	if f.Reply, err = readReply(h); err != nil || f.Reply.Kind != "server_hello" || f.Reply.Version > VersionTLS12 {
		return f, err
	}
	for i := 0; i < 8; i++ {
		typ, body, err := h.next()
		if err != nil {
			return f, nil // devolve o que foi lido até aqui
		}
		switch typ {
		case 11:
			c := cursor{b: body}
			list := cursor{b: c.take(int(c.u8())<<16 | int(c.u16()))}
			for !c.bad && len(list.b) > 0 {
				der := list.take(int(list.u8())<<16 | int(list.u16()))
				if list.bad {
					break
				}
				f.Certs = append(f.Certs, der)
			}
		case 12:
			c := cursor{b: body}
			if c.u8() == 3 { // named_curve
				if g := c.u16(); !c.bad {
					f.Curve = g
				}
			}
		case 14:
			return f, nil
		}
	}
	return f, nil
}
