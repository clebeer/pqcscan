# pqcscan

Scanner de exposição pós-quântica (PQC) para servidores TLS e SSH. Gera um
inventário criptográfico (CBOM, CycloneDX 1.6) e um relatório de exposição.

> Varra apenas sistemas para os quais você tem autorização.

## Instalação

Requer Go 1.27 ou mais recente.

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
avulsos podem ser passados com `-t` (repetível). `--concurrency` (padrão 50),
`--timeout` (padrão 5s, por conexão) e `--target-timeout` (padrão 2m, total por
alvo) controlam o ritmo.

Códigos de saída do `scan`: `0` ao menos um alvo avaliado; `3` nenhum alvo
avaliado; `130` interrompido com Ctrl-C (os resultados parciais são gravados);
`1` erro; `2` uso incorreto.

## Contas Cloudflare

O comando `cloudflare` lê pela API a configuração criptográfica das zonas de
uma conta e gera o mesmo `scan.json`, que alimenta `cbom` e `report`:

```
export CLOUDFLARE_API_TOKEN=...
pqcscan cloudflare -o scan.json
pqcscan cbom   -i scan.json -o cbom.cdx.json
pqcscan report -i scan.json -o relatorio.html
```

- **Somente leitura.** A ferramenta só envia `GET` para
  `https://api.cloudflare.com/client/v4` e não segue redirecionamentos.
- **Token.** Vem só da variável de ambiente `CLOUDFLARE_API_TOKEN`; não é
  aceito por opção de linha de comando e não é gravado em nenhuma saída. Crie
  um token com as permissões de zona `Zone: Read`, `Zone Settings: Read`,
  `SSL and Certificates: Read` e `DNS: Read`, e nada além disso.
- **`--zone exemplo.com`** (repetível) restringe a leitura; sem ela, entram
  todas as zonas que o token enxerga.
- **`--probe`** também sonda por TLS, na porta 443, os hostnames `A`, `AAAA` e
  `CNAME` das zonas. Fica desligado por padrão porque registros fora do proxy
  podem apontar para serviços de terceiros: use só com autorização.

Por zona são verificados: TLS 1.3 (sem ele não há troca de chaves híbrida na
borda), versão mínima de TLS, modo SSL/TLS com a origem, exigência de troca
híbrida com a origem, lista de cifras, HSTS, redirecionamento para HTTPS,
certificados de borda (assinatura e validade), DNSSEC e registros fora do
proxy. Os achados têm prefixo `CF-`.

A avaliação de uma zona é o estado **configurado**, como a API devolve, e não
o observado na rede. Um endpoint que o token não pode ler não derruba a zona:
vira o achado `CF-NOT-READ` e os itens correspondentes ficam sem avaliação.
Não entram WAF, regras de firewall, membros da conta, Zero Trust nem Workers.

## Script para o Nmap (NSE)

O arquivo [nse/pqc-enum.nse](nse/pqc-enum.nse) aplica a mesma técnica dentro do Nmap, para quem já usa o Nmap no dia a dia e quer a situação PQC junto com o resto da varredura. Ele não gera CBOM nem relatório; para isso, use o `pqcscan`.

```bash
nmap -p 443,22 --script ./nse/pqc-enum.nse exemplo.com.br
```

Em portas fora do padrão, acrescente `-sV` para o Nmap reconhecer o serviço como TLS ou SSH. Para enviar só as sondas pós-quânticas (7 conexões por porta em vez de 16), use `--script-args pqc-enum.classical=false`. Para instalar de forma permanente, copie o arquivo para a pasta `scripts` do Nmap e rode `nmap --script-updatedb`.

Como funciona:

- **TLS**: um ClientHello de TLS 1.3 por grupo, oferecendo só aquele grupo e com `key_share` vazio. O servidor só é considerado compatível se responder escolhendo o grupo (HelloRetryRequest). Um handshake de TLS 1.2 verifica se conexões anteriores ao 1.3, sempre clássicas, ainda são aceitas. O certificado do servidor classifica a autenticação.
- **SSH**: lê o banner e o `KEXINIT` do servidor e classifica os algoritmos anunciados.

A saída usa as mesmas situações (`pqc`, `hybrid`, `vulnerable`, `not assessed`) e os mesmos identificadores de achado do `pqcscan`, e também sai estruturada no XML do Nmap (`-oX`). Só são enviadas aberturas de handshake: o script não autentica e não envia dados de aplicação. Sondas sem resposta marcam o resultado como incompleto, sem concluir que o servidor é vulnerável.

Diferenças em relação ao `pqcscan`: o script testa menos grupos (7 pós-quânticos e 7 clássicos), não enumera suites nem versões antigas do TLS, lê só o certificado do servidor (não a cadeia) e não avalia cifras e MACs fracos.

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

Quando parte das sondas fica sem resposta (timeout, limitação de taxa ou estouro
do tempo por alvo), o serviço recebe o achado `SCAN-INCOMPLETE` e não é dado
como vulnerável só pela ausência de um algoritmo.

A autenticação é classificada à parte como clássica, PQC ou desconhecida. No
TLS vale a cadeia enviada: a chave do certificado folha e as assinaturas de
cada certificado (uma folha ML-DSA assinada por AC RSA conta como clássica). O relatório também aponta TLS 1.0/1.1, ausência de TLS 1.3,
algoritmos fracos, RSA abaixo de 2048 bits e certificados expirados.

## Limitações

- Mostra o que o servidor expõe na rede a partir do ponto de varredura; não
  avalia implementação, clientes ou dados em repouso.
- Grupos e algoritmos fora das tabelas em `internal/algo` não são detectados.
- Em TLS 1.2 ou anterior, grupos DHE (`ffdhe*`) não são identificáveis.
- Um servidor que recusa fechando a conexão sem alerta é lido como "não
  suporta"; só timeouts e falhas de conexão marcam a varredura como incompleta.
- A cadeia de certificados não é lida de servidores TLS 1.3 que só aceitem
  grupos que a biblioteca do Go não negocia (ML-KEM-512/768 puros); nesse caso
  sai o achado `CERT-NOT-COLLECTED`.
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

## Licença

[BSD-2-Clause](LICENSE).
