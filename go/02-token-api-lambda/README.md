# Etapa 02 — API HTTP de tokens em AWS Lambda (Go + OpenTofu)

API HTTP que assina e verifica o **formato compacto experimental** da Etapa 01 (`<alg>.<base64url(payload)>.<base64url(sig)>`) com **Ed25519** e **ML-DSA-65 (FIPS 204)**. O mesmo binário roda localmente (`http.Server`) e em **AWS Lambda ARM64** (`provided.al2023`) via **Function URL**.

Este diretório **não** reivindica compatibilidade com JWT, JWS ou JOSE.

## Versões

| Componente | Versão / origem |
| :--- | :--- |
| Go | `1.26.2` (`go.mod`) |
| Ed25519 | `crypto/ed25519` (stdlib, RFC 8032) |
| ML-DSA-65 | `github.com/cloudflare/circl/sign/mldsa/mldsa65` (fixada no `go.mod`) |
| Lambda adapter | `github.com/aws/aws-lambda-go` (`events.LambdaFunctionURLRequest` → `http.Handler`, Function URL BUFFERED) |
| SSM (opcional) | `github.com/aws/aws-sdk-go-v2/service/ssm` |
| Runtime alvo | `provided.al2023`, `linux/arm64`, `CGO_ENABLED=0` |
| OpenTofu | `>= 1.9` |

Nenhuma primitiva criptográfica é implementada à mão. Chaves **não** são geradas por requisição.

## Endpoints

`http.ServeMux` com padrões conscientes de método:

| Método e rota | Algoritmo fixo | Corpo |
| :--- | :--- | :--- |
| `POST /token/ed25519/sign` | `ed25519` | JSON `sub`, `name`, `role`, `iat`, `exp`, `pad?` |
| `POST /token/ed25519/verify` | `ed25519` | `{"token":"..."}` |
| `POST /token/mldsa/sign` | `mldsa65` | mesmo payload lógico |
| `POST /token/mldsa/verify` | `mldsa65` | `{"token":"..."}` |
| `GET /health` | — | — |

O cliente **não** escolhe a implementação via campo `alg` no JSON. A rota determina o assinador/verificador; divergência de `<alg>` no token compacto retorna `401` com `algorithm_mismatch`.

- **Sign 200:** `token`, `algorithm`, `payload_bytes`, `signature_bytes`, `token_bytes`, `duration_us` (tempo de `token.Sign`, não Duration da Lambda).
- **Verify 200:** `valid: true`, metadados de tamanho, `duration_us`, `claims` — **sem ecoar o token**.
- **Verify 401:** `valid: false`, `error` ∈ `invalid_format` \| `algorithm_mismatch` \| `invalid_signature` \| `token_expired`.
- **Health 200:** `status`, `go_version`, `arch`, `algorithms_ready`, `cold_start_init_us` (sem chaves).

O token ML-DSA-65 compacto mínimo fica em torno de **4.5 KB** (Etapa 01). Por isso o token é devolvido **no body JSON**, nunca em header HTTP.

## Chaves (`KEY_SOURCE`)

Geradas ou carregadas **uma vez** no startup (`config.LoadKeys`), injetadas no handler.

| Valor | Comportamento |
| :--- | :--- |
| `ephemeral` (padrão) | Um par Ed25519 e um par ML-DSA-65 em memória, por instância Lambda / processo local. |
| `ssm` | Base64 das chaves privadas em parâmetros SSM (`WithDecryption=true`). Nomes: `SSM_ED25519_PRIVATE_KEY_PARAM`, `SSM_MLDSA65_PRIVATE_KEY_PARAM`. |

Ed25519 aceita seed de 32 B ou chave privada de 64 B. ML-DSA-65 usa o packing CIRCL (`UnmarshalBinary`). O conteúdo **nunca** é logado.

## Observabilidade

Cada sign/verify emite `log/slog` JSON e uma linha **CloudWatch EMF** (`PQC/TokenAPI`) com apenas: `algorithm`, `operation`, `duration_us`, `duration_ms`, `payload_bytes`, `signature_bytes`, `token_bytes`, `result`, `memory_mb`.

Proibido: token completo, claims, payload, bytes de chave.

`duration_us` da API é o tempo da operação criptográfica. **Não misturar** com latência HTTP do cliente nem com `Duration` / `Init Duration` da Lambda (Etapa 04).

## Execução local

A partir da **raiz do repositório**:

```bash
make go-02-test
make -C go/02-token-api-lambda vet
make go-02-build    # linux/arm64, dist/lambda-token-api.zip
make go-02-run      # http://127.0.0.1:8080  (PORT para alterar)
```

Quando `AWS_LAMBDA_RUNTIME_API` está definido, `cmd/api` inicia `lambda.Start` com o adaptador BUFFERED `events.LambdaFunctionURLRequest` → `http.Handler` (o pacote `lambdaurl` da SDK só cobre Function URL em `RESPONSE_STREAM`).

Exemplo (token no body; não copie tokens para git/logs):

```bash
curl -sS -X POST http://127.0.0.1:8080/token/ed25519/sign \
  -H 'Content-Type: application/json' \
  -d '{"sub":"user-123","name":"Roger","role":"admin","iat":1796472000,"exp":1796475600}'
```

## Infraestrutura OpenTofu

Três funções Lambda ARM64 idênticas, variando só a memória: **512 / 1024 / 2048 MB**. Cada uma com Function URL (`authorization_type = NONE`), log group com retenção de 7 dias e IAM mínimo (`AWSLambdaBasicExecutionRole`; leitura SSM só se `enable_ssm_key_source=true`).

### Aviso de segurança

Function URL com `NONE` é **pública**. Use apenas em conta/perfil de experimento, não publique as URLs, e **destrua** os recursos imediatamente após as medições.

### Deploy (somente após revisão do Orquestrador)

**Não** rode `tofu apply` até o Orquestrador aprovar esta etapa.

```bash
make go-02-build
cp go/02-token-api-lambda/infra/terraform.tfvars.example go/02-token-api-lambda/infra/terraform.tfvars
# edite só região / project_name — zero credenciais, account IDs, ARNs ou chaves

make go-02-plan
make go-02-deploy
```

Outputs reais (`function_urls`) ficam no estado local (`.tfstate` gitignorado). Não os cole em arquivos versionados.

Validação sem backend e sem apply:

```bash
tofu -chdir=go/02-token-api-lambda/infra init -backend=false
tofu -chdir=go/02-token-api-lambda/infra validate
```

### Destroy

```bash
make go-02-destroy
```

Confirme no console AWS que as três funções, Function URLs e log groups sumiram.

## Layout

```text
go/02-token-api-lambda/
├── Makefile
├── README.md
├── go.mod / go.sum
├── cmd/api/main.go
├── internal/
│   ├── config/          # env + KEY_SOURCE ephemeral|ssm
│   ├── crypto/          # contrato Ed25519 + ML-DSA-65 (Etapa 01)
│   ├── token/           # formato compacto experimental
│   ├── benchmark/       # payloads 256 B / 1 KB / 4 KB + benches HTTP
│   ├── observability/   # slog JSON + EMF
│   └── handler/         # rotas e testes de segurança HTTP
└── infra/               # OpenTofu (sem .tfvars reais, sem state)
```

## Observações para a Etapa 03

Tokens ML-DSA-65 no header `Authorization` se aproximam do limite típico de headers do API Gateway (~10 KB) com payload de 4 KB. Prefira body, ou payloads pequenos, na arquitetura com Authorizer.
