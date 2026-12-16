# Varredura de contas Cloudflare — design

## Intenção

Avaliar a postura criptográfica de uma conta Cloudflare a partir da
configuração, lida pela API com um token somente leitura, e gerar o mesmo par
de saídas da ferramenta (CBOM e relatório PQC), agora por zona.

A borda da Cloudflare oferece `X25519MLKEM768` a toda zona com TLS 1.3. Varrer
de fora mostra quase sempre "híbrido"; o que varia por conta está na
configuração, e só a API mostra.

## Escopo

- **Dentro:** criptografia e PQC por zona — TLS 1.3, TLS mínimo, modo SSL com
  a origem, PQ para a origem, cifras, HSTS, HTTPS obrigatório, certificados de
  borda, DNSSEC, registros DNS fora do proxy.
- **Fora:** WAF, regras de firewall, membros e 2FA, Access/Zero Trust, túneis,
  Workers.
- **Anti-objetivos:** alterar qualquer configuração; gravar ou imprimir o
  token; afirmar algo que a API não devolveu.

## Abordagens

1. **Subcomando `cloudflare` lendo a API (escolhida).** Vê o que a sonda
   externa não vê e não toca nos servidores.
2. Só gerar a lista de alvos pela API e varrer de fora. Descartada: a borda
   responde igual para quase toda zona.
3. Importar um export do Terraform/dashboard. Descartada: exige passo manual e
   fica desatualizado.

## Interface

```
export CLOUDFLARE_API_TOKEN=...
pqcscan cloudflare -o scan.json [--zone exemplo.com ...] [--probe]
pqcscan cbom   -i scan.json -o cbom.cdx.json
pqcscan report -i scan.json -o relatorio.html
```

- Token só pela variável de ambiente `CLOUDFLARE_API_TOKEN`. Nunca por flag,
  nunca na saída nem em mensagens de erro.
- Somente requisições `GET` a `https://api.cloudflare.com/client/v4`. O
  cliente não tem método de escrita e não segue redirecionamentos.
- Permissões mínimas do token (todas Read): Zone, Zone Settings, SSL and
  Certificates, DNS.
- `--zone` (repetível) restringe às zonas citadas; sem ela, todas as zonas que
  o token enxerga.
- `--probe` roda a sonda TLS atual (porta 443) nos hostnames A/AAAA/CNAME das
  zonas e junta os resultados em `results`. Desligado por padrão: registros
  fora do proxy podem apontar para serviços de terceiros.
- Códigos de saída iguais aos do `scan`: 3 quando nenhuma zona pôde ser lida.

## Endpoints lidos

| Endpoint | Uso |
|---|---|
| `/zones` | lista de zonas (paginado) |
| `/zones/{id}/settings` | `ssl`, `min_tls_version`, `tls_1_3`, `ciphers`, `security_header`, `always_use_https`, `automatic_https_rewrites`, `opportunistic_encryption`, `0rtt`, `tls_client_auth` |
| `/zones/{id}/settings/origin_tls_compliance_modes` | exigência de PQ híbrido para a origem (`pqh`) |
| `/zones/{id}/settings/auto_origin_tls_kex` | troca de chaves automática com a origem |
| `/zones/{id}/ssl/certificate_packs?status=all` | certificados de borda |
| `/zones/{id}/dnssec` | estado e algoritmo do DNSSEC |
| `/zones/{id}/dns_records` | registros e se passam pelo proxy (paginado) |

Um endpoint que falha (permissão ausente, plano sem o recurso) não derruba a
zona: fica registrado em `errors` e vira o achado `CF-NOT-READ`. A API antiga
`origin_post_quantum_encryption` não é lida: a documentação diz que ela não
tem mais efeito.

## Avaliação por zona

- **Troca de chaves (visitante → borda):** TLS 1.3 ligado → híbrida; desligado
  → vulnerável (`CF-TLS13-OFF`, alta). É estado *configurado*, não observado.
- **Autenticação:** pela assinatura dos certificados de borda ativos.
- **Achados:** `CF-SSL-MODE` (off/flexible alta, full média), `CF-MIN-TLS`
  (< 1.2, média), `CF-WEAK-CIPHERS` (média), `CF-HTTPS-NOT-FORCED` (média),
  `CF-HSTS-OFF` (baixa), `CF-ORIGIN-PQ` (baixa: origem sem exigência de PQ
  híbrido), `CF-CERT-EXPIRING` (média), `CF-DNSSEC-OFF` (baixa),
  `CF-DNSSEC-CLASSICAL` (informativa), `CF-DNS-UNPROXIED` (baixa),
  `CF-NOT-READ` (informativa), além do `PQC-AUTH-CLASSICAL` já existente.

## Saídas

- `scan.json` ganha `cloudflare.zones[]`. Arquivos antigos continuam válidos.
- CBOM: cada zona vira um serviço `service:cloudflare:<zona>` com os
  protocolos TLS habilitados, a troca híbrida, os certificados de borda e o
  algoritmo do DNSSEC.
- Relatório e CSV: seção "Zonas Cloudflare" com situação, achados,
  configuração, certificados e registros fora do proxy.

## Testes

Servidor HTTP falso no lugar da API: paginação, erro de permissão em um
endpoint, 429 com nova tentativa, recusa de qualquer método que não `GET`, e o
token ausente de toda saída.
