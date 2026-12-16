# pqcscan — scanner de exposição PQC com inventário CBOM

Data: 2026-12-16 · Status: aprovado

## Intenção

Varrer servidores TLS e SSH expostos na internet, produzir um inventário
criptográfico (CBOM) de cada serviço e, a partir dele, um relatório de
exposição a criptografia pós-quântica (PQC). Uso presumido (leitura do
autor, não confirmada): avaliação de prontidão e migração PQC de um
perímetro externo.

## Objetivos

- Coletar, por serviço (host:porta), tudo que um CBOM precisa em uma passada.
- Emitir CBOM em CycloneDX 1.6 (JSON).
- Emitir relatório de exposição PQC em HTML autocontido e CSV.
- Binário único, sem dependências externas em tempo de execução.

## Não-objetivos

- Descoberta de portas, sub-redes ou subdomínios: só os alvos listados.
- Outros protocolos (IPsec, QUIC, STARTTLS) nesta versão.
- Análise de PCAP (o `pqcdump` do pqcutils).
- Testes de vulnerabilidades de implementação (Heartbleed etc.).

## Anti-objetivos

- Nunca autenticar, nunca enviar dados de aplicação: somente handshakes.
- Nunca reportar "suporta PQC" sem ter observado o servidor aceitar o grupo.

## Abordagens consideradas

1. **Ferramenta nova e independente (escolhida).** Coleta tudo em uma
   passada, modelo de dados próprio pensado para o CBOM. Usa o pqcscan da
   Anvil (BSD-2) como referência de técnica e de tabelas de algoritmos.
2. Wrapper em volta do binário pqcscan + segunda sonda para certificados e
   cifras. Descartada: duas fontes de dados a reconciliar, dependência
   externa.
3. Fork do pqcscan em Rust. Descartada: herda a estrutura do upstream, que
   só modela troca de chaves; exige toolchain Rust.

Escolha do usuário: opção 1.

## Decisões do autor (não discutidas com o usuário)

- **Linguagem: Go.** Já instalado na máquina, binário estático, boa
  concorrência de rede.
- **Sondas TLS com ClientHello montado à mão** (como o pqcscan faz), porque
  `crypto/tls` não permite oferecer um grupo isolado nem grupos que a
  biblioteca não implementa. Um grupo é "suportado" quando o servidor
  responde ServerHello ou HelloRetryRequest selecionando-o.
- **Certificados** obtidos por um handshake completo com `crypto/tls`
  (verificação desligada, só leitura da cadeia).
- **SSH:** leitura do banner e do `SSH_MSG_KEXINIT` do servidor; a conexão é
  encerrada em seguida.
- **Detecção de protocolo:** porta 22/2222 → SSH; demais → TLS; em falha,
  tenta o outro. Sobreposição explícita com `ssh://` ou `tls://` no alvo.

## Interface

```
pqcscan scan   -T alvos.txt | -t host:porta ...  -o scan.json
               [--concurrency 50] [--timeout 5s]
pqcscan cbom   -i scan.json -o cbom.cdx.json
pqcscan report -i scan.json -o relatorio.html [--csv achados.csv]
```

## Dados coletados

**TLS:** versões aceitas (1.0–1.3); cipher suites aceitas por versão; grupos
de troca de chaves aceitos (clássicos, híbridos, PQC puros); cadeia de
certificados (assunto, emissor, validade, algoritmo de assinatura, tipo e
tamanho de chave pública).

**SSH:** banner; listas de KEX, host keys, cifras e MACs do KEXINIT.

## Classificação

Cada algoritmo vem de tabelas embutidas (JSON) com: família, primitiva,
categoria (`classical` | `hybrid` | `pqc`) e nível de segurança quântica
NIST (0 para o que Shor quebra).

Por serviço:

- **Troca de chaves** (risco "harvest now, decrypt later"): `pqc`, `hybrid`,
  ou `vulnerável` se nenhum grupo PQC/híbrido for aceito.
- **Autenticação** (certificado / host key): `pqc` ou `clássica`.
- **Achados adicionais:** protocolos obsoletos (TLS ≤ 1.1), cifras fracas,
  chaves RSA < 2048, SHA-1.

## CBOM (CycloneDX 1.6)

- Um componente `cryptographic-asset` por algoritmo distinto
  (`assetType: algorithm`, com `primitive`, `nistQuantumSecurityLevel`),
  por certificado (`assetType: certificate`) e por protocolo observado
  (`assetType: protocol`, com versão e cipher suites).
- Um `service` por host:porta.
- `dependencies` ligando serviço → protocolo → algoritmos/certificados.
- Valida contra o schema oficial do CycloneDX 1.6.

## Relatório

HTML autocontido: resumo executivo (contagens e percentuais por
classificação), tabela de serviços com filtro, detalhe por serviço, lista
priorizada de achados com recomendação de migração. CSV com um achado por
linha.

## Erros

Alvo inacessível, timeout ou protocolo não reconhecido viram um resultado
com `error` preenchido; aparecem no relatório como "não avaliado" e ficam
fora do CBOM. Um alvo com falha nunca interrompe a varredura.

## Testes

- Unitários: codificação do ClientHello, parsing de ServerHello/HRR/alert,
  parsing do KEXINIT, classificação, geração do CBOM.
- Integração: servidores TLS e SSH locais de teste (em Go) com
  configurações conhecidas.
- Fumaça: alvos públicos conhecidos (ex.: `pq.cloudflareresearch.com:443`,
  `github.com:22`).

## Deixado ao implementador

Estrutura de pacotes, layout exato do HTML, conjunto final de cipher suites
e grupos nas tabelas.
