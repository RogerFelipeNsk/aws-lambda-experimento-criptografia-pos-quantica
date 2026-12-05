# Experimento: Criptografia Pós-Quântica em AWS Lambda

> **Pergunta central:** *Qual é o impacto real de adotar criptografia pós-quântica (ML-DSA-65 / FIPS 204) em uma arquitetura serverless com AWS Lambda para assinar e validar tokens, em comparação com Ed25519?*

Este repositório reúne uma série de experimentos práticos, reprodutíveis e transparentes comparando assinaturas digitais clássicas (**Ed25519**) e pós-quânticas (**ML-DSA-65 — NIST FIPS 204**) em ambientes locais e na **AWS Lambda (ARM64)**.

O projeto foi estruturado como um **monorepo multi-linguagem**: começamos com **Go** (seguindo práticas modernas de Go 1.26+) e, em etapas futuras, expandiremos os mesmos experimentos para outras linguagens (como Rust, Python, etc.) sob os mesmos critérios de medição.

---

## Objetivo e Filosofia do Experimento

O foco deste projeto é **medir o impacto real** — latência, uso de memória, cold start, tamanho de payload/headers HTTP e custo financeiro na AWS — e **não** tentar provar que um algoritmo é universalmente superior ao outro.

### Princípios de rigor técnico
- **Sem resultados inventados:** projeções financeiras nunca são apresentadas como medições reais.
- **Separação estrita:** benchmarks locais (`testing.B`) nunca são misturados com medições reais da AWS; latência HTTP percebida pelo cliente é medida separadamente da `Duration` e `Init Duration` da Lambda.
- **Payloads idênticos:** ambos os algoritmos assinam exatamente o mesmo conteúdo lógico (256 B, 1 KB e 4 KB).
- **Zero implementação criptográfica manual:** apenas bibliotecas oficiais ou amplamente auditadas e mantidas.
- **Transparência sobre formato de token:** caso não haja suporte padronizado JOSE/JWT para ML-DSA-65 nas bibliotecas utilizadas, utiliza-se um formato compacto experimental próprio, claramente documentado (sem alegar compatibilidade com JWT/JWS).
- **Segurança para repositório público:** nenhuma chave privada, conta AWS, ARN real, URL sensível ou arquivo `.tfstate` é versionado.

---

## Algoritmos Comparados

| Algoritmo | Tipo | Padrão | Implementação em Go | Tamanho Chave Pública | Tamanho Chave Privada | Tamanho Assinatura |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| **Ed25519** | Clássico (Curva Elíptica) | RFC 8032 | `crypto/ed25519` (Go stdlib) | 32 B | 64 B | 64 B |
| **ML-DSA-65** | Pós-Quântico (Reticulados) | NIST FIPS 204 (Nível 3) | `github.com/cloudflare/circl/sign/mldsa/mldsa65` | 1.952 B | 4.032 B | 3.309 B |

> *Nota:* Os tamanhos exatos de chave, assinatura e token codificado foram medidos e confirmados automaticamente pelos testes e benchmarks da Etapa 01.

---

## Resumo dos Resultados Reais (Go — AWS Lambda ARM64)

![Resumo dos resultados em Go: Ed25519 vs ML-DSA-65 em AWS Lambda ARM64](./docs/images/go-summary.svg)

Principais conclusões medidas em **Go 1.26.2** (`us-east-1`, Lambda `provided.al2023`, `arm64`, 240 cenários HTTP + CloudWatch Logs Insights):

- **Latência e Memória na AWS Lambda Authorizer (1024 MB):** Ed25519 **1,53 ms p50** (40,4 MB) vs ML-DSA-65 **1,65 ms p50** (40,0 MB) — diferença de apenas **+0,12 ms**, eclipsada pelos **4,72 ms p50** da Lambda API + DynamoDB.
- **O verdadeiro impacto de PQC na AWS foi tamanho de artefato, não CPU:**
  - Chave privada ML-DSA-65 em Base64 (**5.376 B**) excede o limite do **AWS SSM Parameter Store Standard (4.096 B)**, exigindo **SSM Advanced tier** ou **Secrets Manager**.
  - Token ML-DSA-65 + payload JSON de 4 KB gera header `Authorization` de **9.905 B** — passou no API Gateway HTTP API v2 (`431=0`, `403=0`), mas com apenas **335 B** de margem até o limite de 10 KB.
- **Custo em escala (1M / 10M / 100M requisições, ARM64 `us-east-1`, sem free tier):** ~$2,21 / ~$22,10 / ~$220,98 para ambos os algoritmos (`Δ < 0,3%`), pois API Gateway + DynamoDB + Lambda Requests dominam >91% da fatura.

👉 Veja os gráficos detalhados de cada etapa em [**`go/README.md`**](./go/README.md) e o relatório numérico completo em [**`go/RESULTS.md`**](./go/RESULTS.md).

---

## Estrutura do Repositório

```text
.
├── Makefile                  # Comandos unificados para executar qualquer linguagem/etapa a partir da raiz
├── README.md                 # Este documento
├── .gitignore                # Proteção contra vazamento de secrets, chaves, binários e tfstate
├── agents/                   # Diretrizes e templates reutilizáveis do projeto
│   ├── README.md             # Protocolo de engenharia e qualidade
│   ├── standards/            # Diretrizes obrigatórias (Go Moderno, Segurança e Rigor Científico)
│   └── templates/            # Modelos de documentação/status
└── go/                       # Implementação em Go (Go 1.26+, ARM64, OpenTofu)
    ├── Makefile              # Orquestração específica dos projetos em Go
    ├── README.md             # Proposta de arquitetura, dependências e guia de reprodução em Go
    ├── 01-crypto-benchmark/  # Etapa 1: Core criptográfico, formato de token, testes e benchmarks locais
    ├── 02-token-api-lambda/  # Etapa 2: API HTTP + AWS Lambda (Function URL, 512/1024/2048 MB) + OpenTofu
    ├── 03-apigw-lambda-authorizer/ # Etapa 3: API Gateway + Lambda Authorizer + API com banco (DynamoDB) + OpenTofu
    └── 04-loadtest-analysis-report/ # Etapa 4: Testes de carga AWS, coleta CloudWatch, simulação financeira e relatório final
```

---

## Etapas do Experimento (Roadmap em Go)

1. **Etapa 01 — Core Criptográfico e Benchmarks Locais (`go/01-crypto-benchmark`)**
   - Interface comum de assinatura/verificação (`Ed25519` e `ML-DSA-65`).
   - Formato compacto de token experimental (algoritmo + payload Base64URL + assinatura) com validação rigorosa de integridade, algoritmo e expiração.
   - Suíte completa de testes de segurança (adulteração, chave incorreta, algoritmo incorreto, truncamento, expiração, concorrência).
   - Benchmarks Go (`testing.B` com `b.Loop()`) para payloads de 256 B, 1 KB e 4 KB, calculando média, mediana, p95 e desvio padrão.

2. **Etapa 02 — API HTTP de Tokens em AWS Lambda (`go/02-token-api-lambda`)**
   - Endpoints `POST /token/ed25519/sign`, `POST /token/ed25519/verify`, `POST /token/mldsa/sign`, `POST /token/mldsa/verify` e `GET /health`.
   - Deploy em AWS Lambda (`provided.al2023`, `arm64`) com **OpenTofu** comparando perfis de memória (**512 MB**, **1024 MB** e **2048 MB**).
   - Observabilidade estruturada (`log/slog`) e métricas CloudWatch sem vazar tokens ou material criptográfico.

3. **Etapa 03 — Arquitetura Realista: API Gateway + Lambda Authorizer + Banco (`go/03-apigw-lambda-authorizer`)**
   - Evolução para cenário próximo de produção: emissão de token -> validação na borda via **API Gateway (HTTP API v2) + Lambda Authorizer** -> **Lambda API** persistindo/consultando dados em **DynamoDB** (on-demand).
   - Análise prática do impacto de tokens pós-quânticos em cabeçalhos `Authorization`, latência ponta a ponta e cold starts encadeados.

4. **Etapa 04 — Testes de Carga na AWS, Simulação Financeira e Relatório Final (`go/04-loadtest-analysis-report`)**
   - Scripts de carga com concorrência progressiva e coleta automatizada de métricas do cliente e do CloudWatch (`Duration`, `Init Duration`, `Max Memory Used`, erros, p50/p95/p99, throughput).
   - Simulação financeira transparente para **1M**, **10M** e **100M** requisições em ARM64.
   - Tabela comparativa consolidada e relatório técnico base para artigo e LinkedIn.

---

## Como Executar (a partir da raiz)

O `Makefile` da raiz delega para cada projeto/etapa. Execute `make help` para ver todos os comandos disponíveis:

```bash
make help
```

Exemplos:

```bash
# Etapa 01 - Testes e benchmarks locais em Go
make go-01-test
make go-01-bench

# Etapa 02 - Build, testes e deploy OpenTofu da API Lambda em Go
make go-02-test
make go-02-build
make go-02-deploy
make go-02-destroy

# Etapa 03 - Build, testes e deploy OpenTofu do API Gateway + Authorizer + API/DB
make go-03-test
make go-03-build
make go-03-deploy
make go-03-destroy

# Etapa 04 - Carga, coleta e relatório consolidado
make go-04-loadtest
make go-04-report
```

---

## Pré-requisitos

- **Go** `1.26+`
- **OpenTofu** `1.9+`
- **AWS CLI v2** configurado com perfil dedicado de testes (nunca commitar credenciais!)
- **Make**

---

## Segurança e Boas Práticas para Repositório Público

Antes de qualquer `git push`, verifique:
- Nenhum arquivo `.tfstate`, `.tfvars` com dados reais ou `.env` está rastreado pelo Git.
- Chaves criptográficas usadas em testes locais são efêmeras (geradas em memória na inicialização) ou carregadas via AWS Secrets Manager / SSM Parameter Store em ambiente AWS.
- Logs nunca imprimem tokens completos, payloads sensíveis ou chaves privadas.

---

## Licença

A definir (sugestão: MIT para máxima reprodutibilidade pela comunidade).
