# Etapa 01 — Core criptográfico e benchmarks locais (Go)

Projeto autocontido que compara **Ed25519** e **ML-DSA-65 (FIPS 204)** em geração de chaves, assinatura, verificação e no formato compacto experimental de token. Nenhum algoritmo é implementado manualmente.

Este diretório **não** reivindica compatibilidade com JWT, JWS ou JOSE.

## Versões e conformidade

| Algoritmo | Tipo | Padrão | Implementação | Origem | Versão neste módulo |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Ed25519 | Clássico (EdDSA / Curve25519) | RFC 8032 | `crypto/ed25519` | Go standard library | Go `1.26.2` (`go.mod`) |
| ML-DSA-65 | Pós-quântico (reticulados) | NIST FIPS 204, categoria 3 | `github.com/cloudflare/circl/sign/mldsa/mldsa65` | Cloudflare Research (CIRCL) | `v1.6.5` |

- **Toolchain medida:** Go `1.26.2` (`darwin/arm64` no ambiente do agente executor).
- **CGO:** não utilizado (CIRCL em Go puro), adequado para o deploy futuro `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`.
- **Assinatura ML-DSA-65:** `SignTo(..., randomized=false)` — modo determinístico FIPS 204, alinhado ao Ed25519 (também determinístico) para não misturar custo de CSPRNG na medição de `Sign`.

Tamanhos de chave e assinatura **não são copiados de tabelas**: os testes e a CLI medem `PublicKeySize()`, `PrivateKeySize()` e `SignatureSize()` a partir do material gerado. Os valores NIST esperados para ML-DSA-65 (1952 / 4032 / 3309 bytes) e os constantes da stdlib para Ed25519 (32 / 64 / 64) são apenas critérios de conferência.

## Formato compacto experimental

```text
<alg>.<base64url_nopad(payload_json)>.<base64url_nopad(signature)>
```

- `alg` é `ed25519` ou `mldsa65`.
- Payload JSON canônico: `sub`, `name`, `role`, `iat`, `exp` e `pad` opcional (`omitempty`) só para forçar 256 B / 1 KB / 4 KB.
- Input da assinatura: `<alg>.<base64url_nopad(payload_json)>`.
- O algoritmo do token **nunca** seleciona a chave: o verificador é injetado pelo chamador com algoritmo fixo; divergência de `<alg>` é rejeitada antes de `Verify`.
- Expiração: `now.Unix() >= exp` (relógio injetável).

## Layout

```text
go/01-crypto-benchmark/
├── Makefile
├── README.md
├── go.mod
├── go.sum
├── cmd/bench/main.go
└── internal/
    ├── crypto/       # interface comum, Ed25519, ML-DSA-65
    ├── token/        # encode/decode/sign/verify do formato experimental
    └── benchmark/    # payloads exatos, estatísticas, testing.B
```

Chaves são geradas uma vez (CLI/benchmarks) ou injetadas (`NewEd25519Signer`, `NewMLDSA65Signer`). Nunca há keygen dentro de `Sign`.

## Como executar

A partir da **raiz do repositório**:

```bash
make go-01-test    # go test -race -v ./...
make go-01-bench   # go test -run='^$' -bench=. -benchmem -count=5 ./...
make go-01-run     # CLI: warmup 20 + 200 iterações, tabela Markdown
```

A CLI aceita flags (quando invocada direto):

```bash
go run ./cmd/bench -iterations=200 -warmup=20
```

Stdout: relatório Markdown (ambiente, tamanhos, média / mediana / p95 / desvio padrão amostral em µs).
Stderr: `log/slog` JSON com metadados (algoritmo, operação, tamanhos). Tokens completos, payloads e chaves **não** são registrados.

## Segurança

- Sem arquivos de chave, seeds ou tokens persistidos.
- Buffers de chave privada empacotada do ML-DSA-65 são `clear()` após a medição de tamanho.
- Repositório público: nenhum segredo, conta AWS ou URL real.
