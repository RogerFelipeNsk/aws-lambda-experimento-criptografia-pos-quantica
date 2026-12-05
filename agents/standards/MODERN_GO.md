# Padrão Obrigatório: Go Moderno (Go 1.26+)

Referência: [Como evitar que a IA escreva Go de 2020 (HunCoding)](https://huncoding.com/ia-escrevendo-go-moderno/) e **Modern Go Guidelines CLI** para Go `1.26`.

Todo código Go escrito neste repositório **DEVE** ser idiomático para **Go 1.26+** e evitar padrões legados de Go 1.15–1.20.

---

## Checklist Obrigatório de Go Moderno

### 1. Benchmarks e Testes
- **`testing_b_loop`**: Use `for b.Loop() { ... }` no loop principal de todas as funções `BenchmarkXxx(b *testing.B)` em vez de `for i := 0; i < b.N; i++`.
- **`testing_t_context`**: Use `t.Context()` quando um teste precisar de um `context.Context` vinculado ao ciclo de vida do teste (em vez de `context.Background()` ou `context.WithCancel` manual).

### 2. Loops, Concorrência e Sincronização
- **`range_over_int`**: Use `for i := range n` ou `for range n` para iterar de `0` até `n-1`.
- **`loopvar_capture`**: **Não** faça cópias redundantes de variáveis de loop (`v := v`) antes de closures; Go 1.22+ já cria variável por iteração.
- **`sync_waitgroup_go`**: Use `wg.Go(func() { ... })` ao lançar goroutines rastreadas por `sync.WaitGroup` (em vez de `wg.Add(1)` + `defer wg.Done()`).
- **`sync_once_func` / `sync_once_value`**: Use `sync.OnceFunc` e `sync.OnceValue` para inicialização preguiçosa/memoização (ex.: carregamento de chaves/configuração).
- **`atomic_types`**: Use tipos atômicos tipados (`atomic.Bool`, `atomic.Int64`, `atomic.Pointer[T]`).

### 3. Erros e Contexto
- **`errors_as_type`**: Use `errors.AsType[T](err)` em vez de declarar variável e chamar `errors.As(err, &target)`.
- **`errors_is`**: Use `errors.Is(err, target)` em vez de `err == target`.
- **`errors_join`**: Use `errors.Join(...)` para combinar múltiplos erros.
- **`context_cancel_cause` / `context_timeout_deadline_cause`**: Use `context.WithCancelCause` / `context.WithTimeoutCause` quando a causa do cancelamento importar.
- **`context_after_func`**: Use `context.AfterFunc` para cleanup ao cancelar contexto.

### 4. HTTP, JSON e Tipos
- **`http_servemux_patterns`**: Use padrões conscientes de método no `http.ServeMux` (ex.: `mux.HandleFunc("POST /token/ed25519/sign", h.SignEd25519)`, `mux.HandleFunc("GET /health", h.Health)`) e `r.PathValue("id")` para parâmetros de rota. **Não** instale roteadores externos desnecessários.
- **`json_omitzero`**: Use `omitzero` em tags JSON de campos `bool`, numéricos, `struct` e `time.Time` cujo valor zero deva ser omitido; mantenha `omitempty` para strings, slices e maps vazios.
- **`new_expression`**: Use `new(value)` para ponteiros de valores literais/expressões em vez de helpers de ponteiro ou variáveis temporárias criadas só para `&v`.
- **`any`**: Use `any` em vez de `interface{}`.
- **`cmp_or`**: Use `cmp.Or(envVal, defaultVal)` para cadeias de fallback de configuração.
- **`min_max`**: Use os built-ins `min` e `max`.

### 5. Slices, Maps, Strings, Bytes e Tempo
- **`slices` stdlib**: Use `slices.Contains`, `slices.Sort`, `slices.SortFunc` (com `cmp.Compare`), `slices.Clone`, `slices.Collect`, `slices.Sorted`, `slices.Min`, `slices.Max`, `slices.Clip`, `slices.Compact`.
- **`maps` stdlib**: Use `maps.Clone`, `maps.Copy`, `maps.Keys`, `maps.Values`, `maps.DeleteFunc`.
- **`clear`**: Use `clear(m)` ou `clear(s)` para zerar maps/slices (especialmente útil para limpar buffers sensíveis quando aplicável).
- **`strings` / `bytes` modernos**: Use `strings.Cut`, `bytes.Cut`, `strings.CutPrefix`, `strings.CutSuffix`, `strings.SplitSeq`, `strings.Clone`, `bytes.Clone`, `fmt.Appendf`.
- **`time_since` / `time_until`**: Use `time.Since(start)` e `time.Until(deadline)` em vez de `time.Now().Sub(start)`.

### 6. Observabilidade
- Use `log/slog` da biblioteca padrão com `slog.NewJSONHandler` para logs estruturados.

---

## Verificação Recomendada

Se o ambiente do agente possuir o skill `use-modern-go`, execute o CLI de guidelines antes de escrever código Go. Sempre rode `go vet ./...` e `go test -race ./...` antes de marcar a tarefa como `READY_FOR_REVIEW`.
