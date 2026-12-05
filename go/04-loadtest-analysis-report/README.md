# Etapa 04 — Carga controlada, CloudWatch, custos e relatório (Go)

Ferramentas **somente cliente + coleta + relatório**. Não implantam infraestrutura e **não** executam carga contra a AWS até o Orquestrador autorizar o `tofu apply` das Etapas 02 e 03.

Três CLIs:

| Comando | Papel | Artefato |
| :--- | :--- | :--- |
| `cmd/loadtest` | Runner HTTP (cold start, warm, sign/verify, emissão + POST/GET autenticado) | `results/raw/loadtest-*.json` (`kind: client_http`) |
| `cmd/collect` | CloudWatch Logs Insights via `aws-sdk-go-v2` | `results/raw/cloudwatch-*.json` (`kind: lambda_cloudwatch`) |
| `cmd/report` | Markdown comparativo + tabela final + simulação 1M/10M/100M | stdout ou `-out` |

`results/raw/` já está no `.gitignore` da raiz. Nunca commitar URLs reais, Account IDs, tokens ou dumps brutos.

## Versões

| Componente | Versão / origem |
| :--- | :--- |
| Go | `1.26.2` (`go.mod`) |
| AWS SDK | `github.com/aws/aws-sdk-go-v2/config` + `service/cloudwatchlogs` (pinadas no `go.mod`) |
| Preços | tabela pública `us-east-1` ARM64, data `2026-12-05`, free tier **excluído** |

Credenciais: cadeia padrão do SDK (`AWS_PROFILE`, variáveis de ambiente, IMDS). Flag opcional `-profile`. **Nenhum nome de perfil é hardcoded.**

## Métricas — três relógios, nunca misturar

1. **Cliente HTTP** (`cmd/loadtest`): invocações, erros, p50/p95/p99/média/stddev da RTT, throughput req/s, tamanho médio request/response, contagem explícita de `431` e `403`.
2. **Lambda REPORT** (`cmd/collect`): `Duration`, `Billed Duration`, `Init Duration` (só cold start), `Max Memory Used`, timeouts.
3. **EMF** (`duration_us`): crypto (`sign` / `verify` / `issue` / `authorize`) vs DynamoDB (`put` / `get`).

A Function URL da Etapa 02 atende Ed25519 e ML-DSA-65 na **mesma** função; linhas REPORT são mistas. A tabela final **não** atribui `Duration` mista a um algoritmo.

## Cenários

### Etapa 02 — Function URL 512 / 1024 / 2048 MB

- Cold start: concorrência 1 + intervalo (`cold_start_gap`). **Não** força um novo execution environment (isso exige idle longo ou `UpdateFunctionConfiguration`).
- Warm: aquecimento + `sign` e `verify` com concorrência `1, 5, 10, 25` (`wg.Go`).
- Payloads JSON **exatos** 256 B, 1 KB, 4 KB (mesmo conteúdo lógico nos dois algoritmos).
- Rotas: `POST /token/ed25519|mldsa/sign|verify`.

### Etapa 03 — HTTP API v2 + Authorizer + DynamoDB

- Emissão: `POST /auth/{alg}/token`.
- Autenticado: `Authorization: Bearer <token>` em `POST /{alg}/records` e `GET /{alg}/records/{id}`.
- Caso-limite ML-DSA-65 + 4 KB: o runner **conta** `431`/`403` observados; não inventa rejeição da borda.

O runner nunca persiste tokens no JSON de resultados.

## Validação local (sem AWS)

A partir da **raiz do repositório**:

```bash
make go-04-test
make -C go/04-loadtest-analysis-report vet
make -C go/04-loadtest-analysis-report report ARGS='-local configs/local-benchmarks.json'
```

`make loadtest` / `make collect` com o exemplo (`enabled: false`) **não** disparam HTTP nem Insights.

## Coleta real na AWS (depois da revisão)

```bash
export AWS_PROFILE=<seu-perfil-de-experimento>
export AWS_REGION=us-east-1

make go-02-deploy
cd go/03-apigw-lambda-authorizer && go run ./cmd/keygen -put -overwrite
make go-03-deploy

cp go/04-loadtest-analysis-report/configs/scenarios.example.json \
   go/04-loadtest-analysis-report/configs/scenarios.local.json
# preencha base_url / api_base_url / log_groups com outputs do tofu (arquivo *.local.json é gitignorado)
# enabled: true

make -C go/04-loadtest-analysis-report loadtest \
  ARGS='-config configs/scenarios.local.json -out results/raw/loadtest.json'
make -C go/04-loadtest-analysis-report collect \
  ARGS='-config configs/scenarios.local.json -out results/raw/cloudwatch.json'
make -C go/04-loadtest-analysis-report report \
  ARGS='-local configs/local-benchmarks.json -client results/raw/loadtest.json -cloudwatch results/raw/cloudwatch.json -out results/raw/report.md'

make go-02-destroy
make go-03-destroy
```

`-profile` é equivalente a `AWS_PROFILE` para `cmd/collect`. Não coloque o nome do perfil em arquivo versionado.

## Simulação financeira

Calculadora em `internal/pricing` (testada com fixtures; esses números **não** entram no relatório sem `Billed Duration` real):

- Compute Lambda: `requests × inv/req × (MB/1024) × (billed_ms/1000) × $0.0000133334`
- Requests Lambda: `$0.20` / milhão × invocações
- HTTP API v2: `$1.00` / milhão (1º tier, 100M ainda cabe)
- DynamoDB on-demand Standard: `$0.625` / milhão WRU, `$0.125` / milhão RRU
- Free tier excluído; data `2026-12-05`; região `us-east-1`; ARM64

Sem CloudWatch, a Seção D e as células AWS da tabela final são `PENDING_AWS_RUN`.

## Layout

```text
cmd/loadtest collect report
internal/runner          # HTTP + stats p50/p95/p99/stddev
internal/cloudwatch      # parser REPORT/EMF + Logs Insights
internal/pricing         # 1M/10M/100M
internal/report          # Markdown seções A–E + tabela final
internal/stats payload config
configs/scenarios.example.json
configs/local-benchmarks.json
```
