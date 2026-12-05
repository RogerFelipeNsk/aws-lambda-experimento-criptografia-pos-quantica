# Resultados Consolidados — Experimento Go (Ed25519 vs ML-DSA-65 em AWS Lambda)

> **Transparência e rigor científico:** este documento consolida os resultados **reais** coletados nas Etapas 01 a 05, sanitizados para repositório público (sem Account IDs, ARNs, URLs reais ou nomes de perfil AWS). Benchmarks locais (`darwin/arm64`) e medições reais da AWS (`us-east-1`, `linux/arm64`) são mantidos rigorosamente separados.

---

## 1. Ambiente e Versões Exatas

- **Go:** `go1.26.2`
- **Ed25519:** `crypto/ed25519` (Go stdlib — RFC 8032)
- **ML-DSA-65:** `github.com/cloudflare/circl v1.6.5` (`sign/mldsa/mldsa65` — NIST FIPS 204, Categoria 3, modo determinístico `SignTo(..., randomized=false)`)
- **AWS Lambda SDK:** `github.com/aws/aws-lambda-go v1.55.1`
- **OpenTofu:** `v1.9.0` (provider `hashicorp/aws v5.100.0`)
- **Ambiente local (Etapa 01):** `darwin/arm64`, Apple M1 Pro (10 lógicos)
- **Ambiente AWS (Etapas 02, 03 e 05):** `us-east-1`, Lambda `provided.al2023`, `arm64`, `CGO_ENABLED=0`

---

## 2. Etapa 01 — Benchmarks Locais (`darwin/arm64`)

![Benchmarks locais Ed25519 vs ML-DSA-65](./images/01-local-benchmark.svg)

### Tamanhos medidos (bytes)

| Algoritmo | Chave Pública | Chave Privada | Assinatura | Token 256 B | Token 1 KB | Token 4 KB |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Ed25519** | 32 | 64 | 64 | 437 | 1.461 | 5.557 |
| **ML-DSA-65** | 1.952 | 4.032 | 3.309 | 4.763 | 5.787 | 9.883 |
| **Razão (ML-DSA / Ed25519)** | **61,0×** | **63,0×** | **51,7×** | **10,9×** | **4,0×** | **1,8×** |

### Latência `testing.B` (`b.Loop()`, `count=5`, mediana aproximada em µs/op)

| Operação | Ed25519 (µs/op) | ML-DSA-65 (µs/op) | Observação |
| :--- | ---: | ---: | :--- |
| KeyGen | 16,1 | 156,0 | ~9,7× mais lento (executado apenas no startup) |
| Sign 256 B | 20,0 | 86,1 | Rejection sampling FIPS 204 |
| Sign 1 KB | 21,3 | 548,0 | Não monotônico devido ao rejection sampling |
| Sign 4 KB | 25,5 | 206,0 | Depende do par `(chave, mensagem)` |
| Verify 256 B | 43,7 | 47,8 | Praticamente empatado (~1,09×) |
| Verify 1 KB | 44,2 | 48,8 | Praticamente empatado (~1,10×) |
| Verify 4 KB | 46,4 | 56,1 | Praticamente empatado (~1,21×) |

---

## 3. Etapa 02 — AWS Lambda Function URL (512 MB vs 1024 MB vs 2048 MB)

![AWS Lambda Function URL perfis de memória](./images/02-lambda-memory-profiles.svg)

Métricas coletadas diretamente do **CloudWatch Logs Insights** (`REPORT` lines + EMF, 0 timeouts):

| Função (Memória) | Invocações | Cold Starts | Duration p50 / p95 / p99 / média (ms) | Billed Média (ms) | Init p50 / p95 (ms) | Max Memory Média (MB) | EMF Crypto Média (µs) |
| :--- | ---: | ---: | :--- | ---: | :--- | ---: | ---: |
| `stage02-512mb` | 1.066 | 10 | 1,67 / 3,89 / 11,11 / 2,14 | 3,50 | 96,29 / 102,81 | 31,88 | 383,1 |
| `stage02-1024mb` | 1.067 | 11 | 1,64 / 3,39 / 5,39 / 1,91 | 3,33 | 97,40 / 100,49 | 31,88 | 302,2 |
| `stage02-2048mb` | 1.060 | 13 | 1,68 / 5,30 / 5,88 / 2,09 | 3,68 | 99,10 / 104,55 | 31,44 | 488,7 |

**Principais observações:**
- **Escalar memória não acelerou:** `512 MB`, `1024 MB` e `2048 MB` tiveram mediana quase idêntica (~1,65 ms) e consumo real de ~31,8 MB de RAM.
- **Chaves efêmeras sob concorrência:** com `KEY_SOURCE=ephemeral`, concorrência `1` teve 0 erros, mas com concorrência `≥ 5` novos containers Lambda geram pares de chaves distintos, causando `401 invalid_signature` quando `verify` cai em outro container. Em produção serverless, chaves precisam ser compartilhadas via SSM/Secrets Manager (como na Etapa 03).

---

## 4. Etapa 03 — API Gateway HTTP API v2 + Lambda Authorizer + DynamoDB

![API Gateway + Lambda Authorizer + Header Authorization](./images/03-apigw-authorizer-and-header.svg)

Métricas coletadas diretamente do **CloudWatch Logs Insights** (`1024 MB`, ARM64, `us-east-1`, 0 timeouts):

| Função Lambda | Invocações | Cold Starts | Duration p50 / p95 / p99 / média (ms) | Billed Média (ms) | Init p50 / p95 (ms) | Max Memory Média (MB) | EMF Média (µs) |
| :--- | ---: | ---: | :--- | ---: | :--- | ---: | ---: |
| `stage03-issuer` | 575 | 11 | 1,48 / 3,21 / 5,96 / 1,77 | 6,52 | 216,68 / 275,19 | 40,35 | 351,2 (crypto) |
| `stage03-authorizer-ed25519` | 525 | 11 | **1,53** / 2,96 / 4,64 / 1,70 | **5,85** | 183,63 / 206,49 | **40,41** | 237,3 (crypto) |
| `stage03-authorizer-mldsa65` | 498 | 11 | **1,65** / 3,03 / 3,97 / 1,80 | **6,22** | 190,31 / 198,36 | **40,04** | 184,3 (crypto) |
| `stage03-api` (DynamoDB) | 1.038 | 11 | 4,72 / 6,76 / 112,45 / 6,09 | 7,64 | 97,54 / 140,24 | 42,74 | 4.629,3 (DynamoDB) |

### Achados práticos de produção na AWS
1. **Diferença sub-milissegundo na validação:** o Authorizer ML-DSA-65 ficou apenas **+0,12 ms** acima do Ed25519 na mediana (1,65 ms vs 1,53 ms) e empatou em memória (~40 MB).
2. **Limite do SSM Parameter Store Standard (4.096 B):** a chave privada ML-DSA-65 em Base64 mede **5.376 bytes**, estourando o limite do SSM Standard e exigindo **SSM Advanced tier** (ou AWS Secrets Manager).
3. **Orçamento do header `Authorization` no API Gateway HTTP API v2 (10.240 B):** o token ML-DSA-65 com payload JSON de 4 KB gerou `Authorization: Bearer ...` de **9.905 bytes** — na AWS real passou com **`status_431 = 0` e `status_403 = 0`**, mas deixou apenas **335 bytes de folga** para todos os demais headers HTTP da requisição.

---

## 5. Etapa 04 — Simulação Financeira (1M / 10M / 100M, ARM64)

![Simulação financeira ARM64](./images/04-cost-projection-arm64.svg)

**Premissas explícitas (projeção, não fatura):** `us-east-1`, ARM64, free tier excluído, tabela pública AWS de `2026-12-05` (Lambda Compute `$0.0000133334`/GB-s, Lambda Requests `$0.20`/M, HTTP API v2 `$1.00`/M, DynamoDB On-Demand `$0.625`/M WRU), aplicada sobre o `Billed Duration` real do CloudWatch no caminho `apigw_auth_post` (Authorizer + API + DynamoDB):

| Volume | Compute Lambda | Requests Lambda | API Gateway | DynamoDB WRU | Total Projetado |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **1.000.000** | $0.1848 | $0.4000 | $1.0000 | $0.6250 | **$2.2098** |
| **10.000.000** | $1.8481 | $4.0000 | $10.0000 | $6.2500 | **$22.0981** |
| **100.000.000** | $18.4809 | $40.0000 | $100.0000 | $62.5000 | **$220.9809** |

> O compute Lambda representa apenas **8,4%** do custo total. Considerando a diferença de `Billed Duration` médio entre os dois Authorizers (`6,221 ms` vs `5,850 ms` = `+0,371 ms` em 1024 MB), o impacto adicional de ML-DSA-65 é de apenas **~$0.0049 por milhão de requisições (~0,22%)** — sem contar o custo fixo mensal do SSM Advanced tier (~$0,05/mês por parâmetro) ou Secrets Manager.

---

## 6. Tabela Final Obrigatória

| Indicador | Ed25519 | ML-DSA-65 |
| :--- | :--- | :--- |
| **Key generation** | 16,1 µs (local) | 156,0 µs (local) |
| **Sign latency** | 20,0 µs @ 256 B (local) | 86,1 µs @ 256 B (local) |
| **Verify latency** | 43,7 µs @ 256 B (local) | 47,8 µs @ 256 B (local) |
| **Signature size** | 64 B | 3.309 B |
| **Public key size** | 32 B | 1.952 B |
| **Private key size** | 64 B | 4.032 B (5.376 B em Base64 no SSM) |
| **Token size** | 437 B @ 256 B payload | 4.763 B @ 256 B payload |
| **Lambda duration (Authorizer AWS, 1024 MB)** | 1,53 ms p50 / 1,70 ms média | 1,65 ms p50 / 1,80 ms média |
| **Max memory (Authorizer AWS, 1024 MB)** | 40,4 MB | 40,0 MB |
| **Estimated cost (`apigw_auth_post`, 1M / 10M / 100M)** | ~$2,21 / ~$22,10 / ~$220,98 | ~$2,21 / ~$22,10 / ~$220,98 (Δ < 0,3%) |
