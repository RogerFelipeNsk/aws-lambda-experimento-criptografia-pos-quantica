# Central de Orquestração de Agentes (`agents/`)

Este diretório define o protocolo de trabalho entre o **Orquestrador** (agente principal que coordena arquitetura, revisão e integração) e os **Agentes Executores** (agentes acionados para implementar cada etapa do experimento de forma isolada e incremental).

---

## Estrutura

```text
agents/
├── README.md                         # Este protocolo
├── standards/
│   ├── MODERN_GO.md                  # Padrões obrigatórios de Go Moderno (Go 1.26+ / HunCoding)
│   └── SECURITY_AND_RULES.md         # Rigor científico, segurança criptográfica e repo público
├── templates/
│   ├── STATUS_TEMPLATE.md            # Modelo oficial de arquivo de status de etapa
│   └── MESSAGE_TEMPLATE.md           # Modelo oficial de mensagem entre agentes/orquestrador
├── tasks/
│   ├── 01-go-crypto-benchmark.md     # Instruções da Etapa 01 (Core criptográfico + benchmarks locais)
│   ├── 02-go-token-api-lambda.md     # Instruções da Etapa 02 (API HTTP + AWS Lambda + OpenTofu)
│   ├── 03-go-apigw-authorizer.md     # Instruções da Etapa 03 (API Gateway + Lambda Authorizer + DynamoDB)
│   └── 04-go-loadtest-report.md      # Instruções da Etapa 04 (Carga AWS + CloudWatch + Custos + Relatório)
├── status/
│   ├── go-01-status.md               # Status vivo da Etapa 01
│   ├── go-02-status.md               # Status vivo da Etapa 02
│   ├── go-03-status.md               # Status vivo da Etapa 03
│   └── go-04-status.md               # Status vivo da Etapa 04
└── messages/                         # Mensagens trocadas entre agentes e orquestrador
```

---

## Protocolo de Execução (Para Agentes Executores)

Ao receber uma tarefa de `agents/tasks/XX-*.md`, o agente executor **DEVE**:

1. **Ler os pré-requisitos obrigatórios antes de escrever qualquer código:**
   - `agents/standards/MODERN_GO.md`
   - `agents/standards/SECURITY_AND_RULES.md`
   - O arquivo da sua etapa em `agents/tasks/`
   - O arquivo de status da etapa anterior (quando aplicável) em `agents/status/`
   - Quaisquer mensagens pendentes direcionadas a si em `agents/messages/`
2. **Atualizar o status da sua etapa** em `agents/status/go-XX-status.md` para `IN_PROGRESS` ao iniciar.
3. **Executar estritamente o escopo da etapa**, validando todos os critérios de aceite (`go test -race ./...`, `go vet ./...`, benchmarks, `tofu validate`, etc.).
4. **Comunicar bloqueios, decisões ou handoffs** criando um arquivo em `agents/messages/` seguindo `agents/templates/MESSAGE_TEMPLATE.md`.
   - Convenção de nome: `YYYYMMDD-HHMMSS-<remetente>-to-<destinatario>-<assunto-curto>.md`
   - Exemplo: `20261205-143000-agent-go-01-to-orchestrator-handoff.md`
5. **Finalizar atualizando o status** em `agents/status/go-XX-status.md` para `READY_FOR_REVIEW` (nunca `APPROVED` — apenas o Orquestrador aprova após validação).

---

## Protocolo do Orquestrador

O Orquestrador:
- **Não** implementa diretamente o código das etapas delegadas, salvo correções pontuais autorizadas pelo usuário.
- Revisa cada entrega comparando os critérios de aceite da tarefa em `agents/tasks/` com os artefatos criados e o status em `agents/status/`.
- Executa validações independentes (`make go-XX-test`, `git status` para checar ausência de segredos, revisão de padrões de Go Moderno).
- Responde dúvidas/bloqueios via `agents/messages/` e altera o status da etapa para `APPROVED` ou `CHANGES_REQUESTED`.
- Só libera a próxima etapa após a etapa anterior estar `APPROVED`.

---

## Ordem de Execução das Etapas (Go)

```mermaid
flowchart LR
    S1["01: Core Cripto + Benchmarks Locais"] --> S2["02: API HTTP + Lambda Function URL + OpenTofu"]
    S2 --> S3["03: API Gateway + Lambda Authorizer + API/DynamoDB"]
    S3 --> S4["04: Carga AWS + CloudWatch + Custos + Relatório"]
```
