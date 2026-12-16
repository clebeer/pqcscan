// Package sshprobe lê o banner e o KEXINIT de um servidor SSH, sem autenticar.
package sshprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"pqcscan/internal/model"
)

const (
	maxBannerLines = 20
	maxLine        = 255
	maxPacket      = 256 * 1024
	msgKexInit     = 20
)

var errNotSSH = errors.New("resposta não é SSH")

// Probe lê a identificação e o SSH_MSG_KEXINIT do servidor e encerra.
func Probe(ctx context.Context, conn net.Conn, timeout time.Duration) (*model.SSHResult, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	br := bufio.NewReaderSize(conn, 4096)
	banner := ""
	for i := 0; i < maxBannerLines && banner == ""; i++ {
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			banner = line
		}
	}
	if banner == "" {
		return nil, errNotSSH
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return &model.SSHResult{Banner: banner}, nil // SSH-1: sem KEXINIT a ler
	}
	if _, err := conn.Write([]byte("SSH-2.0-pqcscan\r\n")); err != nil {
		return nil, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	plen, pad := int(binary.BigEndian.Uint32(hdr[:4])), int(hdr[4])
	if plen < 2 || plen > maxPacket || pad >= plen {
		return nil, errNotSSH
	}
	rest := make([]byte, plen-1)
	if _, err := io.ReadFull(br, rest); err != nil {
		return nil, err
	}
	kex, hk, ciphers, macs, err := parseKexInit(rest[:len(rest)-pad])
	if err != nil {
		return nil, err
	}
	return &model.SSHResult{Banner: banner, Kex: kex, HostKeys: hk, Ciphers: ciphers, MACs: macs}, nil
}

func readLine(br *bufio.Reader) (string, error) {
	var b []byte
	for len(b) <= maxLine {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		b = append(b, c)
	}
	return "", errNotSSH
}

// Marcadores de extensão que aparecem na lista de KEX mas não são algoritmos.
var pseudoKex = map[string]bool{
	"ext-info-s": true, "ext-info-c": true,
	"kex-strict-s-v00@openssh.com": true, "kex-strict-c-v00@openssh.com": true,
}

// parseKexInit extrai as listas de algoritmos (sentido servidor→cliente para
// cifras e MACs) do payload de um SSH_MSG_KEXINIT.
func parseKexInit(payload []byte) (kex, hostKeys, ciphers, macs []string, err error) {
	if len(payload) < 17 || payload[0] != msgKexInit {
		return nil, nil, nil, nil, errNotSSH
	}
	p := payload[17:]
	var lists [10][]string
	for i := range lists {
		if len(p) < 4 {
			return nil, nil, nil, nil, errNotSSH
		}
		n := int(binary.BigEndian.Uint32(p))
		p = p[4:]
		if n < 0 || n > len(p) {
			return nil, nil, nil, nil, errNotSSH
		}
		for _, name := range strings.Split(string(p[:n]), ",") {
			if name != "" {
				lists[i] = append(lists[i], name)
			}
		}
		p = p[n:]
	}
	for _, k := range lists[0] {
		if !pseudoKex[k] {
			kex = append(kex, k)
		}
	}
	return kex, lists[1], lists[3], lists[5], nil
}
