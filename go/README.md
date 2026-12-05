# Experimento em Go — Ed25519 vs ML-DSA-65 em AWS Lambda (ARM64)

Este diretório contém a implementação completa, reprodutível e executada na AWS do experimento de Criptografia Pós-Quântica em **Go 1.26.2**, com runtime **AWS Lambda ARM64 (`provided.al2023`)** e infraestrutura em **OpenTofu 1.9.0**.

> Para a tabela completa de números e premissas sanitizadas, veja também [`RESULTS.md`](./RESULTS.md).

---

## 1. Seleção e Justificativa de Bibliotecas

| Componente | Biblioteca / Versão | Origem / Padrão | Justificativa |
| :--- | :--- | :--- | :--- |
| **Ed25519** | `crypto/ed25519` (Go `1.26.2`) | Go stdlib · RFC 8032 | Oficial, auditada, tempo constante, zero dependências externas. |
| **ML-DSA-65** | `github.com/cloudflare/circl v1.6.5` (`sign/mldsa/mldsa65`) | Cloudflare Research · NIST FIPS 204 (Cat. 3) | `crypto/mldsa` não faz parte da stdlib do Go 1.26.2; CIRCL é 100% Go puro (`CGO_ENABLED=0`), auditada e mantida pela Cloudflare. |
| **AWS Lambda** | `github.com/aws/aws-lambda-go v1.55.1` | AWS oficial | Integração nativa com Function URL (BUFFERED), HTTP API v2 e Lambda Authorizer. |
| **HTTP / Logs** | `net/http` (`ServeMux` moderno) + `log/slog` | Go stdlib | Zero frameworks pesados no cold start; JSON estruturado + CloudWatch EMF sem vazar tokens/chaves. |
| **Banco / SSM** | `aws-sdk-go-v2` (`dynamodb`, `ssm`) | AWS oficial | Persistência serverless on-demand e gestão segura de chaves com menor privilégio. |

---

## 2. Formato Compacto de Token Experimental

Não reivindicamos compatibilidade com JWT/JWS (o ecossistema JOSE padrão em Go ainda não padroniza ML-DSA-65). Utilizamos um formato compacto experimental próprio:

```text
<alg>.<base64url_nopad(payload_json)>.<base64url_nopad(signature)>
```

- A assinatura cobre `<alg>.<base64url_nopad(payload_json)>`, vinculando criptograficamente o algoritmo ao payload.
- **Anti-algorithm confusion:** o algoritmo informado no token **nunca** escolhe a chave ou verificador; cada rota e cada Lambda Authorizer fixa o algoritmo esperado e rejeita divergências antes de chamar `Verify`.

---

## 3. Resultados Detalhados por Etapa

### Etapa 01 — Core Criptográfico e Benchmarks Locais ([`01-crypto-benchmark/`](./01-crypto-benchmark/))
Interface comum `Signer`/`Verifier`, testes de segurança/concorrência (`-race`) e benchmarks `testing.B` (`b.Loop()`) para payloads de `256 B`, `1 KB` e `4 KB`.

![Etapa 01 — Benchmarks Locais](./images/01-local-benchmark.svg)

- **Destaque:** a assinatura ML-DSA-65 é **51,7× maior** (3.309 B vs 64 B) e a chave privada é **63× maior** (4.032 B vs 64 B), mas o tempo de **verificação** (`Verify`) ficou praticamente empatado com Ed25519 (~47,8 µs vs ~43,7 µs).

---

### Etapa 02 — API HTTP + AWS Lambda Function URL ([`02-token-api-lambda/`](./02-token-api-lambda/))
API HTTP (`POST /token/{ed25519,mldsa}/{sign,verify}`, `GET /health`) empacotada em binário estático ARM64 (`3.7 MB` zipado) e implantada via OpenTofu em **512 MB, 1024 MB e 2048 MB**.

![Etapa 02 — AWS Lambda Function URL Perfis de Memória](./images/02-lambda-memory-profiles.svg)

- **Destaque:** os 3 perfis tiveram mediana quase idêntica (**1,64–1,68 ms**), Init p50 de **~97 ms** e consumo real de **~31,8 MB** de RAM — escalar para 2048 MB não acelerou a execução.

---

### Etapa 03 — API Gateway + Lambda Authorizer + DynamoDB ([`03-apigw-lambda-authorizer/`](./03-apigw-lambda-authorizer/))
Arquitetura realista com **API Gateway HTTP API v2**, **Lambda Issuer**, **2 Lambda Authorizers dedicados** (IAM de menor privilégio: leem apenas a chave pública no SSM) e **Lambda API + DynamoDB On-Demand**.

![Etapa 03 — API Gateway + Lambda Authorizer + Header Authorization](./images/03-apigw-authorizer-and-header.svg)

- **Destaques reais na AWS (`us-east-1`, `1024 MB`, ARM64):**
  - **Authorizer Ed25519 vs ML-DSA-65:** Duration p50 de **1,53 ms vs 1,65 ms** (+0,12 ms) e Max Memory de **40,4 MB vs 40,0 MB** — diferença sub-milissegundo frente aos **4,72 ms** da Lambda API + DynamoDB.
  - **Limite SSM Standard (4.096 B):** a chave privada ML-DSA-65 em Base64 mede **5.376 B**, exigindo **SSM Advanced tier** ou AWS Secrets Manager.
  - **Header `Authorization` (limite 10.240 B):** ML-DSA-65 + 4 KB JSON gerou **9.905 B** — passou na AWS (`431=0`, `403=0`), mas deixou apenas **335 B** de folga para outros headers.

---

### Etapa 04 — Carga Controlada, Coleta CloudWatch e Simulação Financeira ([`04-loadtest-analysis-report/`](./04-loadtest-analysis-report/))
Runner de carga (`cmd/loadtest`), coletor CloudWatch Logs Insights (`cmd/collect`), calculadora ARM64 (1M/10M/100M) e gerador de relatório Markdown (`cmd/report`).

![Etapa 04 — Simulação Financeira AWS ARM64](./images/04-cost-projection-arm64.svg)

- **Destaque:** no fluxo autenticado com DynamoDB (`apigw_auth_post`), o compute Lambda representa apenas **8,4%** da fatura total (~$2,21/1M, ~$22,10/10M, ~$220,98/100M) — adotar ML-DSA-65 altera o custo variável em **menos de 0,3%**.

---

## 4. Como Reproduzir

A partir da **raiz do repositório**:

```bash
# Testes de todas as etapas (-race)
make go-test-all

# Etapa 01 (local)
make go-01-test
make go-01-bench
make go-01-run

# Etapas 02 e 03 (AWS com OpenTofu — use perfil dedicado via env)
export AWS_PROFILE=<seu-perfil>
export AWS_REGION=us-east-1

make go-02-deploy
cd go/03-apigw-lambda-authorizer && go run ./cmd/keygen -put -overwrite && cd ../..
make go-03-deploy

# Etapa 04 (carga, coleta CloudWatch e relatório — ver go/04-loadtest-analysis-report/README.md)
# Sempre destruir ao concluir:
make go-02-destroy
make go-03-destroy
```

## 5. Diretrizes de Código

Todo código Go segue estritamente o **Modern Go Guidelines** para Go 1.26 ([`../agents/standards/MODERN_GO.md`](../agents/standards/MODERN_GO.md)) e as regras de segurança para repositório público ([`../agents/standards/SECURITY_AND_RULES.md`](../agents/standards/SECURITY_AND_RULES.md)).
