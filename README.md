# pqcscan

Scanner de exposição pós-quântica (PQC) para servidores TLS e SSH. Gera um
inventário criptográfico (CBOM, CycloneDX 1.6) e um relatório de exposição.

> Varra apenas sistemas para os quais você tem autorização.

## Instalação

Requer Go 1.24 ou mais recente.

```bash
go build -o pqcscan ./cmd/pqcscan
```

## Uso

```bash
./pqcscan scan -T alvos.txt -o scan.json
./pqcscan cbom -i scan.json -o cbom.cdx.json
./pqcscan report -i scan.json -o relatorio.html --csv achados.csv
```

`alvos.txt` tem um alvo por linha; linhas vazias e comentários (`#`) são ignorados:

```
exemplo.com.br              # porta 443, TLS
mail.exemplo.com.br:993
ssh://bastion.exemplo.com.br   # porta 22, SSH
[2001:db8::1]:8443
```

Sem prefixo, o protocolo é detectado: portas 22 e 2222 tentam SSH primeiro, as
demais tentam TLS primeiro. `tls://` e `ssh://` forçam um protocolo. Alvos
avulsos podem ser passados com `-t` (repetível). `--concurrency` (padrão 50) e
`--timeout` (padrão 5s, por conexão) controlam o ritmo.

## O que é coletado

- **TLS:** versões aceitas (1.0 a 1.3), cipher suites por versão, grupos de
  troca de chaves (clássicos, híbridos como `X25519MLKEM768` e ML-KEM puro) e a
  cadeia de certificados (algoritmo e tamanho de chave, assinatura, validade).
- **SSH:** identificação do servidor e as listas de KEX, chaves de host, cifras
  e MACs anunciadas.

A ferramenta só inicia handshakes: não autentica nem envia dados de aplicação.
São abertas algumas dezenas de conexões curtas por alvo TLS (uma por grupo e
por cipher suite testados) e uma por alvo SSH.

## Classificação

| Troca de chaves | Significado |
|---|---|
| Vulnerável | Nenhuma troca híbrida ou pós-quântica aceita: tráfego gravado hoje pode ser decifrado no futuro |
| Híbrido | Aceita troca clássica combinada com ML-KEM (ou sntrup761, no SSH) |
| PQC | Aceita troca puramente pós-quântica |
| Não avaliado | Alvo inacessível ou protocolo não reconhecido |

A autenticação (certificado ou chave de host) é classificada à parte como
clássica ou PQC. O relatório também aponta TLS 1.0/1.1, ausência de TLS 1.3,
algoritmos fracos, RSA abaixo de 2048 bits e certificados expirados.

## Limitações

- Mostra o que o servidor expõe na rede a partir do ponto de varredura; não
  avalia implementação, clientes ou dados em repouso.
- Grupos e algoritmos fora das tabelas em `internal/algo` não são detectados.
- Em TLS 1.2 ou anterior, grupos DHE (`ffdhe*`) não são identificáveis.
- Não cobre STARTTLS, QUIC nem IPsec.

## Desenvolvimento

```bash
go test ./...
```

O teste do CBOM valida a saída contra o schema oficial do CycloneDX 1.6
(`internal/cbom/testdata`).

## Créditos

A técnica de sondagem e parte das tabelas de algoritmos tomam como referência o
[pqcscan da Anvil Secure](https://github.com/anvilsecure/pqcutils) (BSD-2-Clause).
