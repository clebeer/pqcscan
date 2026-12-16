package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nada"}, {"scan"}, {"scan", "-t", "h:0"}, {"scan", "-t", "h", "--concurrency", "0"}, {"scan", "-t", "http://h"}, {"scan", "-t", "h", "--target-timeout", "0s"}, {"cbom", "extra"}, {"scan", "--nao-existe"}} {
		var ue usageError
		if err := run(args, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); !errors.As(err, &ue) {
			t.Errorf("%v: esperava erro de uso, veio %v", args, err)
		}
	}
}

func TestPipeline(t *testing.T) {
	dir := t.TempDir()
	scanFile := filepath.Join(dir, "scan.json")
	var stderr bytes.Buffer
	// porta 1 em loopback: recusa imediata, sem tocar a rede externa
	err := run([]string{"scan", "-t", "127.0.0.1:1", "-T", "-", "-o", scanFile, "--timeout", "300ms"},
		strings.NewReader("\ufeff# alvos\n127.0.0.1:1\ntls://127.0.0.1:2\n"), &bytes.Buffer{}, &stderr)
	var ee exitError
	if !errors.As(err, &ee) || ee.code != 3 {
		t.Fatalf("todos os alvos falharam: esperava código 3, veio %v", err)
	}
	if !strings.Contains(stderr.String(), "[2/2]") || !strings.Contains(stderr.String(), "2 não avaliado(s)") {
		t.Errorf("progresso/resumo: %s", stderr.String())
	}
	var out bytes.Buffer
	if err := run([]string{"cbom", "-i", scanFile, "-o", "-"}, nil, &out, &stderr); err != nil || !strings.Contains(out.String(), `"specVersion": "1.6"`) {
		t.Fatal(err, out.String())
	}
	html, csv := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.csv")
	if err := run([]string{"report", "-i", scanFile, "-o", html, "--csv", csv}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{html, csv} {
		if st, err := os.Stat(f); err != nil || st.Size() == 0 {
			t.Errorf("%s: %v", f, err)
		}
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte("{não é json"), 0o644)
	if err := run([]string{"cbom", "-i", bad}, nil, &out, &stderr); err == nil {
		t.Error("JSON inválido deveria falhar")
	}
	if err := run([]string{"report", "-i", filepath.Join(dir, "nao-existe.json")}, nil, &out, &stderr); err == nil {
		t.Error("arquivo inexistente deveria falhar")
	}
}
