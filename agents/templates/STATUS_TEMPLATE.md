# Status da Etapa: <STAGE_ID> — <STAGE_TITLE>

- **Responsável (Agente):** `<agent-id>`
- **Tarefa de origem:** `agents/tasks/<task-file>.md`
- **Diretório alvo:** `<path>`
- **Estado atual:** `NOT_STARTED` | `IN_PROGRESS` | `BLOCKED` | `READY_FOR_REVIEW` | `CHANGES_REQUESTED` | `APPROVED`
- **Última atualização:** `<YYYY-MM-DD HH:MM TZ>`

---

## Checklist de Critérios de Aceite

- [ ] Critério 1
- [ ] Critério 2
- [ ] Testes automatizados passando (`make go-XX-test`)
- [ ] Padrões de Go Moderno verificados (`agents/standards/MODERN_GO.md`)
- [ ] Verificação de segurança e ausência de dados sensíveis (`agents/standards/SECURITY_AND_RULES.md`)

---

## Artefatos Criados / Modificados

- (listar caminhos relativos dos arquivos criados ou alterados)

---

## Evidências de Validação

> Cole aqui os comandos executados e um resumo factual dos resultados (sem inventar métricas).

```text
# Exemplo:
# $ make go-01-test
# PASS ...
```

---

## Pendências, Riscos ou Bloqueios

- Nenhum até o momento.

---

## Notas do Orquestrador

- (Reservado para revisão e aprovação do Orquestrador)
