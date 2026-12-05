# Etapa 03 — API Gateway HTTP API v2 + Lambda Authorizer + DynamoDB

Arquitetura serverless próxima de produção: **Issuer** emite o token compacto experimental, dois **Lambda Authorizers** dedicados validam `Authorization: Bearer <token>` na borda (Ed25519 vs ML-DSA-65) e a **API protegida** grava/lê registros no DynamoDB vinculados ao `sub` autenticado.

Este diretório **não** reivindica compatibilidade com JWT, JWS ou JOSE.

## Versões

| Componente | Versão / origem |
| :--- | :--- |
| Go | `1.26.2` (`go.mod`) |
| Ed25519 | `crypto/ed25519` (stdlib) |
| ML-DSA-65 | `github.com/cloudflare/circl` (fixada no `go.mod`) |
| Lambda | `github.com/aws/aws-lambda-go` (HTTP API v2 payload 2.0 + Simple Response) |
| DynamoDB / SSM | `aws-sdk-go-v2` |
| Runtime | `provided.al2023`, `linux/arm64`, `CGO_ENABLED=0` |
| OpenTofu | `>= 1.9` |

Chaves **não** são geradas por requisição. Issuer e Authorizer **não** compartilham o mesmo IAM.

## Rotas (HTTP API v2)

| Rota | Auth | Destino |
| :--- | :--- | :--- |
| `POST /auth/ed25519/token` | pública | Issuer |
| `POST /auth/mldsa/token` | pública | Issuer |
| `POST /ed25519/records` | Authorizer Ed25519 | API + DynamoDB |
| `GET /ed25519/records/{id}` | Authorizer Ed25519 | API + DynamoDB |
| `POST /mldsa/records` | Authorizer ML-DSA-65 | API + DynamoDB |
| `GET /mldsa/records/{id}` | Authorizer ML-DSA-65 | API + DynamoDB |

Cada authorizer tem `EXPECTED_ALGORITHM` fixo. O `<alg>` do token **nunca** escolhe o verificador (`algorithm_mismatch` → 401 na borda).

`authorizer_result_ttl_in_seconds` padrão **0** (mede verificação em toda chamada). Cache > 0 é opção de produção, não do experimento.

## Menor privilégio nas chaves

| Função | Material | SSM | IAM |
| :--- | :--- | :--- | :--- |
| Issuer | chaves **privadas** | `SecureString` + `GetParameter` + `kms:Decrypt` (`kms:ViaService=ssm`) | sem DynamoDB |
| Authorizer Ed25519 | chave **pública** Ed25519 | `String` | **sem** acesso às privadas |
| Authorizer ML-DSA-65 | chave **pública** ML-DSA-65 | `String` | **sem** acesso às privadas |
| API | nenhum | — | `PutItem`/`GetItem` na tabela |

O OpenTofu **não** cria valores de parâmetros (isso seria material de chave no estado). `cmd/keygen` gera pares efêmeros e, com `-put`, grava no SSM.

```bash
cd go/03-apigw-lambda-authorizer
go run ./cmd/keygen                 # dry-run: nomes, sem imprimir chaves
go run ./cmd/keygen -put -overwrite # requer credenciais AWS; não redirecione stdout para git
```

## Header `Authorization` vs limite HTTP API (~10 KB)

Medição **local** (não é resultado AWS). Limite documentado: **10 240 bytes** por header e para o conjunto nome+valor dos headers.

A suíte `internal/headersize` mede `Authorization: Bearer <token>` para payloads JSON de 256 B / 1 KB / 4 KB. Token ML-DSA-65 com payload 4 KB fica perto do teto; o orçamento restante para Host e demais headers é estreito. Documentar no handoff os bytes medidos — **não** inventar se a AWS rejeitaria em runtime.

## Observabilidade

`log/slog` JSON + EMF (`PQC/APIGW`) com algoritmo, operação (`issue`/`authorize`/`put`/`get`), durações, tamanhos e `result`. Proibido: token, `Authorization`, claims, body do registro, bytes de chave.

`duration_us` é a operação local (sign/verify/DynamoDB). **Não misturar** com `Duration`/`Init Duration` da Lambda nem com latência do cliente (Etapa 04).

## Validação local

A partir da **raiz**:

```bash
make go-03-test
make -C go/03-apigw-lambda-authorizer vet
make go-03-build
tofu -chdir=go/03-apigw-lambda-authorizer/infra init -backend=false
tofu -chdir=go/03-apigw-lambda-authorizer/infra validate
```

Issuer local (`KEY_SOURCE=ephemeral` **não** compartilha chaves com o authorizer):

```bash
KEY_SOURCE=ephemeral go run ./cmd/issuer
```

## Deploy (somente após revisão do Orquestrador)

**Não** rode `tofu apply` nesta etapa.

1. `make go-03-build`
2. `go run ./cmd/keygen -put -overwrite` na conta de experimento
3. Copiar `infra/terraform.tfvars.example` → `terraform.tfvars` (gitignorado)
4. `make go-03-plan` / `make go-03-deploy`
5. Não versionar `api_endpoint`, tfstate ou URLs
6. `make go-03-destroy` ao terminar

Issuer e authorizers falham no init se os parâmetros SSM não existirem — isso é esperado.

## Layout

```text
cmd/issuer|authorizer|api|keygen
internal/crypto token config observability store issuer authz records
internal/lambdahttp headersize payloads httpserver
infra/
```
