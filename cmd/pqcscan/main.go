// pqcscan varre servidores TLS e SSH, gera um inventário criptográfico (CBOM)
// e um relatório de exposição pós-quântica.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"pqcscan/internal/assess"
	"pqcscan/internal/cbom"
	"pqcscan/internal/cloudflare"
	"pqcscan/internal/model"
	"pqcscan/internal/report"
	"pqcscan/internal/scan"
)

const usage = `pqcscan ` + scan.Version + ` — inventário criptográfico e exposição pós-quântica de servidores TLS/SSH

Uso:
  pqcscan scan   -T alvos.txt | -t host:porta ...  -o scan.json
                 [--concurrency 50] [--timeout 5s] [--target-timeout 2m]
  pqcscan cloudflare -o scan.json [--zone exemplo.com ...] [--probe]
  pqcscan cbom   -i scan.json -o cbom.cdx.json
  pqcscan report -i scan.json -o relatorio.html [--csv achados.csv]

Alvos: host, host:porta, [ipv6]:porta; prefixos tls:// e ssh:// forçam o protocolo.
Sem porta assume 443 (22 com ssh://). Use "-" como arquivo para stdin/stdout.

cloudflare lê, somente com GET, a configuração criptográfica das zonas de uma
conta. O token vem da variável de ambiente CLOUDFLARE_API_TOKEN e precisa só
das permissões Zone, Zone Settings, SSL and Certificates e DNS, todas Read.
--probe também sonda por TLS (porta 443) os hostnames das zonas.

Códigos de saída do scan e do cloudflare: 0 = ao menos um alvo ou zona
avaliado; 3 = nenhum; 130 = interrompido (resultados parciais gravados);
1 = erro; 2 = uso.

Varra apenas sistemas para os quais você tem autorização.
`

// exitError encerra com um código próprio depois de o trabalho ter sido feito.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

// substituíveis nos testes
var (
	getenv    = os.Getenv
	cfBaseURL = cloudflare.DefaultBaseURL
)

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	var ue usageError
	var ee exitError
	switch {
	case errors.As(err, &ee):
		fmt.Fprintf(os.Stderr, "aviso: %v\n", err)
		os.Exit(ee.code)
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
	case errors.As(err, &ue):
		fmt.Fprintf(os.Stderr, "erro: %v\n\n%s", err, usage)
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "erro: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError{"informe um comando"}
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	switch args[0] {
	case "scan":
		var targets multi
		file := fs.String("T", "", "arquivo com um alvo por linha")
		out := fs.String("o", "scan.json", "arquivo de saída")
		conc := fs.Int("concurrency", 50, "alvos varridos em paralelo")
		timeout := fs.Duration("timeout", 5*time.Second, "tempo limite por conexão")
		budget := fs.Duration("target-timeout", 2*time.Minute, "tempo limite total por alvo")
		fs.Var(&targets, "t", "alvo (pode repetir)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *conc < 1 || *timeout <= 0 || *budget <= 0 {
			return usageError{"--concurrency, --timeout e --target-timeout devem ser positivos"}
		}
		var list []model.Target
		seen := map[model.Target]bool{}
		add := func(ts ...model.Target) {
			for _, t := range ts {
				if !seen[t] {
					seen[t] = true
					list = append(list, t)
				}
			}
		}
		for _, s := range targets {
			t, err := scan.ParseTarget(s)
			if err != nil {
				return usageError{err.Error()}
			}
			add(t)
		}
		if *file != "" {
			r, closeFn, err := openIn(*file, stdin)
			if err != nil {
				return err
			}
			ts, err := scan.ReadTargets(r)
			closeFn()
			if err != nil {
				return fmt.Errorf("%s: %w", *file, err)
			}
			add(ts...)
		}
		if len(list) == 0 {
			return usageError{"nenhum alvo informado (use -t ou -T)"}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		// depois do primeiro Ctrl-C, devolve o sinal ao padrão: o segundo encerra na hora
		context.AfterFunc(ctx, stop)
		res := scan.Run(ctx, list, scan.Options{Concurrency: *conc, Timeout: *timeout, TargetTimeout: *budget}, func(done, total int, r model.ServiceResult) {
			status := r.Proto
			if r.Error != "" {
				status = "erro: " + r.Error
			}
			fmt.Fprintf(stderr, "[%d/%d] %s — %s\n", done, total, r.Target.Addr(), status)
		})
		counts := map[assess.Status]int{}
		for _, r := range res.Results {
			counts[assess.Assess(r).KexStatus]++
		}
		fmt.Fprintf(stderr, "\n%d alvo(s): %d vulnerável(is), %d híbrido(s), %d PQC, %d não avaliado(s)\n", len(list),
			counts[assess.StatusVulnerable], counts[assess.StatusHybrid], counts[assess.StatusPQC], counts[assess.StatusNotAssessed])
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		if err := writeOut(*out, stdout, append(data, '\n')); err != nil {
			return err
		}
		switch {
		case ctx.Err() != nil:
			return exitError{130, "varredura interrompida; resultados parciais gravados"}
		case counts[assess.StatusNotAssessed] == len(list):
			return exitError{3, "nenhum alvo pôde ser avaliado"}
		}
		return nil

	case "cloudflare":
		var zones multi
		out := fs.String("o", "scan.json", "arquivo de saída")
		probe := fs.Bool("probe", false, "sondar por TLS (porta 443) os hostnames das zonas")
		conc := fs.Int("concurrency", 50, "alvos varridos em paralelo com --probe")
		timeout := fs.Duration("timeout", 5*time.Second, "tempo limite por conexão com --probe")
		budget := fs.Duration("target-timeout", 2*time.Minute, "tempo limite total por alvo com --probe")
		fs.Var(&zones, "zone", "zona a ler (pode repetir; padrão: todas as que o token enxerga)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *conc < 1 || *timeout <= 0 || *budget <= 0 {
			return usageError{"--concurrency, --timeout e --target-timeout devem ser positivos"}
		}
		token := getenv("CLOUDFLARE_API_TOKEN")
		if token == "" {
			return usageError{"defina a variável de ambiente CLOUDFLARE_API_TOKEN com um token somente leitura"}
		}
		client, err := cloudflare.New(token)
		if err != nil {
			return usageError{"CLOUDFLARE_API_TOKEN: " + err.Error()}
		}
		client.BaseURL = cfBaseURL
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		context.AfterFunc(ctx, stop)

		res := model.ScanFile{Tool: "pqcscan", Version: scan.Version, Start: time.Now().UTC(), Results: []model.ServiceResult{}}
		cf, missing, err := client.Collect(ctx, cloudflare.Options{Zones: zones, Progress: func(done, total int, z model.CFZone) {
			note := fmt.Sprintf("%d achado(s)", len(assess.Zone(z).Findings))
			if len(z.Errors) > 0 {
				note += fmt.Sprintf(", %d leitura(s) com erro", len(z.Errors))
			}
			fmt.Fprintf(stderr, "[%d/%d] %s — %s\n", done, total, z.Name, note)
		}})
		if err != nil && ctx.Err() == nil {
			return fmt.Errorf("cloudflare: %w", err)
		}
		for _, name := range missing {
			fmt.Fprintf(stderr, "aviso: zona não encontrada ou sem acesso: %s\n", name)
		}
		res.Cloudflare = &cf

		if *probe && ctx.Err() == nil {
			var list []model.Target
			seen := map[string]bool{}
			for _, z := range cf.Zones {
				for _, r := range z.Records {
					host := strings.ToLower(strings.TrimSuffix(r.Name, "."))
					if host == "" || strings.Contains(host, "*") || seen[host] {
						continue
					}
					seen[host] = true
					list = append(list, model.Target{Host: host, Port: 443, Proto: "tls"})
				}
			}
			fmt.Fprintf(stderr, "\nsondando %d hostname(s) na porta 443\n", len(list))
			probed := scan.Run(ctx, list, scan.Options{Concurrency: *conc, Timeout: *timeout, TargetTimeout: *budget}, func(done, total int, r model.ServiceResult) {
				status := r.Proto
				if r.Error != "" {
					status = "erro: " + r.Error
				}
				fmt.Fprintf(stderr, "[%d/%d] %s — %s\n", done, total, r.Target.Addr(), status)
			})
			res.Results = probed.Results
		}
		res.End = time.Now().UTC()

		counts, sev, read := map[assess.Status]int{}, map[string]int{}, 0
		for _, z := range cf.Zones {
			a := assess.Zone(z)
			counts[a.KexStatus]++
			for _, f := range a.Findings {
				sev[f.Severity]++
			}
			if z.Settings != nil {
				read++
			}
		}
		fmt.Fprintf(stderr, "\n%d zona(s): %d vulnerável(is), %d híbrida(s), %d não avaliada(s); achados: %d alta, %d média, %d baixa\n", len(cf.Zones),
			counts[assess.StatusVulnerable], counts[assess.StatusHybrid], counts[assess.StatusNotAssessed], sev["high"], sev["medium"], sev["low"])
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		if err := writeOut(*out, stdout, append(data, '\n')); err != nil {
			return err
		}
		switch {
		case ctx.Err() != nil:
			return exitError{130, "leitura interrompida; resultados parciais gravados"}
		case read == 0:
			return exitError{3, "nenhuma zona pôde ser lida"}
		}
		return nil

	case "cbom":
		in := fs.String("i", "scan.json", "arquivo de varredura")
		out := fs.String("o", "cbom.cdx.json", "arquivo de saída")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		s, err := load(*in, stdin)
		if err != nil {
			return err
		}
		data, err := cbom.Generate(s)
		if err != nil {
			return err
		}
		return writeOut(*out, stdout, append(data, '\n'))

	case "report":
		in := fs.String("i", "scan.json", "arquivo de varredura")
		out := fs.String("o", "relatorio.html", "arquivo HTML de saída")
		csvOut := fs.String("csv", "", "arquivo CSV de achados (opcional)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		s, err := load(*in, stdin)
		if err != nil {
			return err
		}
		var buf strings.Builder
		if err := report.HTML(&buf, s); err != nil {
			return err
		}
		if err := writeOut(*out, stdout, []byte(buf.String())); err != nil {
			return err
		}
		if *csvOut != "" {
			buf.Reset()
			if err := report.CSV(&buf, s); err != nil {
				return err
			}
			return writeOut(*csvOut, stdout, []byte(buf.String()))
		}
		return nil

	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	case "version", "--version":
		fmt.Fprintln(stdout, scan.Version)
		return nil
	}
	return usageError{fmt.Sprintf("comando desconhecido: %q", args[0])}
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("argumento inesperado: %q", fs.Arg(0))}
	}
	return nil
}

func openIn(path string, stdin io.Reader) (io.Reader, func(), error) {
	if path == "-" {
		return stdin, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

func load(path string, stdin io.Reader) (model.ScanFile, error) {
	var s model.ScanFile
	r, closeFn, err := openIn(path, stdin)
	if err != nil {
		return s, err
	}
	defer closeFn()
	if err := json.NewDecoder(r).Decode(&s); err != nil {
		return s, fmt.Errorf("%s: arquivo de varredura inválido: %w", path, err)
	}
	return s, nil
}

func writeOut(path string, stdout io.Writer, data []byte) error {
	if path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
