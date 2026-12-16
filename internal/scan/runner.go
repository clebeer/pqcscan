package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"pqcscan/internal/model"
	"pqcscan/internal/sshprobe"
	"pqcscan/internal/tlsprobe"
)

const Version = "0.1.0"

type Options struct {
	Concurrency   int
	Timeout       time.Duration // por conexão
	TargetTimeout time.Duration // por alvo; zero = 24 × Timeout
}

// Run varre todos os alvos. Falhas individuais viram resultados com Error;
// a ordem de Results é a dos alvos de entrada.
func Run(ctx context.Context, targets []model.Target, opt Options, progress func(done, total int, r model.ServiceResult)) model.ScanFile {
	if opt.Concurrency < 1 {
		opt.Concurrency = 1
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.TargetTimeout <= 0 {
		opt.TargetTimeout = 24 * opt.Timeout
	}
	out := model.ScanFile{Tool: "pqcscan", Version: Version, Start: time.Now().UTC(), Results: make([]model.ServiceResult, len(targets))}
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < min(opt.Concurrency, len(targets)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				r := scanOne(ctx, targets[i], opt.Timeout, opt.TargetTimeout)
				mu.Lock()
				out.Results[i] = r
				done++
				if progress != nil {
					progress(done, len(targets), r)
				}
				mu.Unlock()
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	out.End = time.Now().UTC()
	return out
}

func scanOne(parent context.Context, t model.Target, timeout, budget time.Duration) (res model.ServiceResult) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	res.Target = t
	defer func() {
		// uma sonda nunca pode derrubar a varredura inteira
		if p := recover(); p != nil {
			res.TLS, res.SSH, res.Proto = nil, nil, ""
			res.Error = fmt.Sprintf("erro interno: %v", p)
		}
	}()
	if err := parent.Err(); err != nil {
		res.Error = "varredura cancelada"
		return
	}
	ip, err := resolve(ctx, t.Host, timeout)
	if err != nil {
		res.Error = "DNS: " + err.Error()
		return
	}
	res.IP = ip
	addr := net.JoinHostPort(ip, strconv.Itoa(t.Port))
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	}

	order := []string{"tls", "ssh"}
	switch {
	case t.Proto != "":
		order = []string{t.Proto}
	case t.Port == 22 || t.Port == 2222:
		order = []string{"ssh", "tls"}
	}
	var firstErr error
	for _, proto := range order {
		var err error
		switch proto {
		case "tls":
			var r *model.TLSResult
			if r, err = tlsprobe.Probe(ctx, dial, t.Host, timeout); err == nil {
				res.Proto, res.TLS = "tls", r
				return
			}
		case "ssh":
			var r *model.SSHResult
			var c net.Conn
			if c, err = dial(ctx); err == nil {
				r, err = sshprobe.Probe(ctx, c, timeout)
				c.Close()
				if err == nil {
					res.Proto, res.SSH = "ssh", r
					return
				}
			}
		}
		if firstErr == nil {
			firstErr = err
		}
		if isDialError(err) {
			break // não conectou: não adianta tentar outro protocolo
		}
	}
	res.Error = firstErr.Error()
	switch {
	case parent.Err() != nil:
		res.Error = "varredura cancelada"
	case ctx.Err() != nil:
		res.Error = "tempo limite do alvo excedido"
	}
	return
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func resolve(ctx context.Context, host string, timeout time.Duration) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP.String(), nil
		}
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("sem endereços para %s", host)
	}
	return addrs[0].IP.String(), nil
}
