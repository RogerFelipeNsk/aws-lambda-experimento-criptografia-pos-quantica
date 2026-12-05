// Package report generates the comparative Markdown document.
// AWS fields without collected data are written as PENDING_AWS_RUN.
package report

import (
	"fmt"
	"strings"
	"time"

	"loadtest-analysis-report/internal/cloudwatch"
	"loadtest-analysis-report/internal/pricing"
	"loadtest-analysis-report/internal/runner"
)

// PendingAWS is the only allowed placeholder for uncollected AWS measurements.
const PendingAWS = "PENDING_AWS_RUN"

// LocalSizes is key/signature/token sizes in bytes from Etapa 01.
type LocalSizes struct {
	PublicKey  int `json:"public_key"`
	PrivateKey int `json:"private_key"`
	Signature  int `json:"signature"`
	Token256   int `json:"token_256"`
	Token1024  int `json:"token_1024"`
	Token4096  int `json:"token_4096"`
}

// LocalLatencyUS is testing.B median microseconds/op from Etapa 01.
type LocalLatencyUS struct {
	KeyGen     float64 `json:"keygen"`
	Sign256    float64 `json:"sign_256"`
	Sign1024   float64 `json:"sign_1024"`
	Sign4096   float64 `json:"sign_4096"`
	Verify256  float64 `json:"verify_256"`
	Verify1024 float64 `json:"verify_1024"`
	Verify4096 float64 `json:"verify_4096"`
}

// LocalEnv is the host that produced the local benches.
type LocalEnv struct {
	Go    string `json:"go"`
	OS    string `json:"os"`
	Arch  string `json:"arch"`
	CPU   string `json:"cpu"`
	CIRCL string `json:"circl"`
}

// LocalBenchmarks is transcribed from the Etapa 01 handoff (real local data).
type LocalBenchmarks struct {
	Source               string                    `json:"source"`
	Note                 string                    `json:"note"`
	Environment          LocalEnv                  `json:"environment"`
	SizesBytes           map[string]LocalSizes     `json:"sizes_bytes"`
	LatencyUSBenchMedian map[string]LocalLatencyUS `json:"latency_us_bench_median"`
}

// Input is everything the Markdown generator may use. Nil AWS reports stay pending.
type Input struct {
	GeneratedAt time.Time
	GoVersion   string
	Module      string
	Local       LocalBenchmarks
	Client      *runner.Report
	CloudWatch  *cloudwatch.Report
	Pricing     map[string][]pricing.Comparison // path -> comparisons; omitted => pending
	PriceTable  pricing.Table
}

// Markdown renders the full comparative report in Portuguese.
func Markdown(in Input) string {
	var b strings.Builder
	when := in.GeneratedAt
	if when.IsZero() {
		when = time.Now().UTC()
	}
	fmt.Fprintf(&b, "# Relatório comparativo — Ed25519 vs ML-DSA-65 em AWS Lambda\n\n")
	fmt.Fprintf(&b, "- Gerado em: `%s`\n", when.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- Módulo: `%s`\n", in.Module)
	fmt.Fprintf(&b, "- Go: `%s`\n", in.GoVersion)
	fmt.Fprintf(&b, "- Constante de ausência AWS: `%s` (nunca preenchida com estimativa disfarçada)\n\n", PendingAWS)
	b.WriteString("Latência HTTP do cliente, `Duration`/`Billed Duration`/`Init Duration` da Lambda e `duration_us` EMF (crypto vs DynamoDB) são grandezas distintas e aparecem em seções distintas.\n\n")

	writeSectionA(&b, in.Local)
	writeSectionB(&b, in.Client, in.CloudWatch)
	writeSectionC(&b, in.Client, in.CloudWatch)
	writeSectionD(&b, in)
	writeSectionE(&b, in)
	writeFinalTable(&b, in)
	return b.String()
}

func writeSectionA(b *strings.Builder, loc LocalBenchmarks) {
	b.WriteString("## Seção A — Benchmarks locais (Etapa 01)\n\n")
	b.WriteString("**Não misturar com resultados AWS.** Microbenchmarks `testing.B` (`b.Loop()`) e CLI estatística em `darwin/arm64`.\n\n")
	if loc.Source != "" {
		fmt.Fprintf(b, "- Fonte: %s\n", loc.Source)
	}
	fmt.Fprintf(b, "- Ambiente: Go `%s`, `%s/%s`, CPU `%s`, CIRCL `%s`\n",
		loc.Environment.Go, loc.Environment.OS, loc.Environment.Arch, loc.Environment.CPU, loc.Environment.CIRCL)
	if loc.Note != "" {
		fmt.Fprintf(b, "- Nota: %s\n", loc.Note)
	}
	b.WriteString("\n### Tamanhos (bytes)\n\n")
	b.WriteString("| Algoritmo | Chave pública | Chave privada | Assinatura | Token 256 B | Token 1 KB | Token 4 KB |\n")
	b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, alg := range []string{"ed25519", "mldsa65"} {
		s, ok := loc.SizesBytes[alg]
		if !ok {
			continue
		}
		fmt.Fprintf(b, "| `%s` | %d | %d | %d | %d | %d | %d |\n",
			alg, s.PublicKey, s.PrivateKey, s.Signature, s.Token256, s.Token1024, s.Token4096)
	}
	b.WriteString("\n### Latência `testing.B` (mediana aproximada, µs/op)\n\n")
	b.WriteString("| Operação | ed25519 | mldsa65 |\n")
	b.WriteString("| :--- | ---: | ---: |\n")
	ed := loc.LatencyUSBenchMedian["ed25519"]
	pq := loc.LatencyUSBenchMedian["mldsa65"]
	fmt.Fprintf(b, "| KeyGen | %.1f | %.1f |\n", ed.KeyGen, pq.KeyGen)
	fmt.Fprintf(b, "| Sign 256 B | %.1f | %.1f |\n", ed.Sign256, pq.Sign256)
	fmt.Fprintf(b, "| Sign 1 KB | %.1f | %.1f |\n", ed.Sign1024, pq.Sign1024)
	fmt.Fprintf(b, "| Sign 4 KB | %.1f | %.1f |\n", ed.Sign4096, pq.Sign4096)
	fmt.Fprintf(b, "| Verify 256 B | %.1f | %.1f |\n", ed.Verify256, pq.Verify256)
	fmt.Fprintf(b, "| Verify 1 KB | %.1f | %.1f |\n", ed.Verify1024, pq.Verify1024)
	fmt.Fprintf(b, "| Verify 4 KB | %.1f | %.1f |\n", ed.Verify4096, pq.Verify4096)
	b.WriteString("\nSign/TokenEncode ML-DSA-65 **não** escala de forma monotônica com o payload: FIPS 204 usa rejection sampling. Verify ML-DSA-65 ficou na mesma ordem de grandeza do Ed25519 nos benches locais.\n\n")
}

func writeSectionB(b *strings.Builder, client *runner.Report, cw *cloudwatch.Report) {
	b.WriteString("## Seção B — AWS Lambda Function URL (Etapa 02, 512 / 1024 / 2048 MB)\n\n")
	b.WriteString("Function URL BUFFERED, ARM64, `provided.al2023`. Cold start vs warm, `sign` vs `verify`, concorrência 1/5/10/25, payloads 256 B / 1 KB / 4 KB.\n\n")
	writeClientSubset(b, client, "02")
	writeCWSubset(b, cw, "02")
}

func writeSectionC(b *strings.Builder, client *runner.Report, cw *cloudwatch.Report) {
	b.WriteString("## Seção C — API Gateway HTTP API v2 + Authorizer + DynamoDB (Etapa 03)\n\n")
	b.WriteString("Emissão pública (`POST /auth/{alg}/token`) e chamada autenticada (`Authorization: Bearer <token>`) `POST`/`GET` nas rotas protegidas. O caso-limite ML-DSA-65 + payload JSON 4 KB no header deve reportar `status_431` e `status_403` **somente quando observados**.\n\n")
	writeClientSubset(b, client, "03")
	writeCWSubset(b, cw, "03")
}

func writeClientSubset(b *strings.Builder, client *runner.Report, stage string) {
	b.WriteString("### Latência HTTP do cliente (não é Duration da Lambda)\n\n")
	if client == nil {
		fmt.Fprintf(b, "%s — nenhum artefato `client_http` foi fornecido (loadtest contra a AWS ainda não executado).\n\n", PendingAWS)
		return
	}
	var n int
	b.WriteString("| Cenário | Alg | Op | Mem MB | Payload | Conc | N | Erros | p50 ms | p95 ms | p99 ms | média ms | stddev | req/s | req B | resp B | 431 | 403 |\n")
	b.WriteString("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, r := range client.Results {
		if r.Scenario.Stage != stage {
			continue
		}
		n++
		s := r.Stats
		fmt.Fprintf(b, "| %s | %s | %s | %d | %d | %d | %d | %d | %.3f | %.3f | %.3f | %.3f | %.3f | %.3f | %.0f | %.0f | %d | %d |\n",
			r.Scenario.Name, r.Scenario.Algorithm, r.Scenario.Operation, r.Scenario.MemoryMB, r.Scenario.PayloadBytes, r.Scenario.Concurrency,
			s.Invocations, s.Errors, s.LatencyMS.P50, s.LatencyMS.P95, s.LatencyMS.P99, s.LatencyMS.Mean, s.LatencyMS.StdDev,
			s.ThroughputRPS, s.MeanRequestBytes, s.MeanResponseBytes, s.Status431, s.Status403)
	}
	if n == 0 {
		fmt.Fprintf(b, "\n%s — o artefato de cliente não contém cenários da etapa %s.\n", PendingAWS, stage)
	}
	b.WriteString("\n")
}

func writeCWSubset(b *strings.Builder, cw *cloudwatch.Report, stage string) {
	b.WriteString("### CloudWatch Logs — Duration / Init Duration / Max Memory Used / EMF\n\n")
	if cw == nil {
		fmt.Fprintf(b, "%s — nenhum artefato `lambda_cloudwatch` foi fornecido (`cmd/collect` ainda não executado).\n\n", PendingAWS)
		return
	}
	var n int
	b.WriteString("| Função | Inv | Cold | Duration p50/p95/p99/média ms | Billed média ms | Init p50/p95 ms | MaxMem média MB | EMF crypto µs | EMF DynamoDB µs | Timeouts |\n")
	b.WriteString("| :--- | ---: | ---: | :--- | ---: | :--- | ---: | ---: | ---: | ---: |\n")
	for _, fn := range cw.Functions {
		if fn.Stage != stage {
			continue
		}
		n++
		fmt.Fprintf(b, "| %s | %d | %d | %.3f / %.3f / %.3f / %.3f | %.3f | %.3f / %.3f | %.3f | %.1f | %.1f | %d |\n",
			fn.Label, fn.Invocations, fn.ColdStarts,
			fn.DurationMS.P50, fn.DurationMS.P95, fn.DurationMS.P99, fn.DurationMS.Mean,
			fn.BilledDurationMS.Mean,
			fn.InitDurationMS.P50, fn.InitDurationMS.P95,
			fn.MaxMemoryUsedMB.Mean,
			fn.EMFCryptoUS.Mean, fn.EMFDynamoDBUS.Mean, fn.Timeouts)
	}
	if n == 0 {
		fmt.Fprintf(b, "\n%s — o artefato CloudWatch não contém funções da etapa %s.\n", PendingAWS, stage)
	}
	b.WriteString("\n")
}

func writeSectionD(b *strings.Builder, in Input) {
	b.WriteString("## Seção D — Simulação financeira (1M / 10M / 100M, ARM64)\n\n")
	t := in.PriceTable
	if t.Region == "" {
		t = pricing.DefaultUSEast1
	}
	fmt.Fprintf(b, "Premissas explícitas (não são medições):\n\n")
	fmt.Fprintf(b, "- Região: `%s`\n", t.Region)
	fmt.Fprintf(b, "- Arquitetura: `%s`\n", t.Architecture)
	fmt.Fprintf(b, "- Data da tabela de preços: `%s`\n", t.RetrievedOn)
	fmt.Fprintf(b, "- Free tier: **excluído** (`free_tier_excluded=%v`)\n", t.FreeTierExcluded)
	fmt.Fprintf(b, "- Lambda compute (1º tier ARM): `$%.10f` / GB-segundo\n", t.LambdaComputePerGBSecond)
	fmt.Fprintf(b, "- Lambda requests: `$%.2f` / milhão\n", t.LambdaRequestsPerMillion)
	fmt.Fprintf(b, "- API Gateway HTTP API v2: `$%.2f` / milhão (1º tier, até 300M)\n", t.HTTPAPIRequestsPerMillion)
	fmt.Fprintf(b, "- DynamoDB on-demand Standard: `$%.3f` / milhão WRU, `$%.3f` / milhão RRU\n", t.DynamoDBWritesPerMillionWRU, t.DynamoDBReadsPerMillionRRU)
	fmt.Fprintf(b, "- Tiers de volume superiores: **ignorados** (100M req e o GB-s projetado cabem no 1º tier)\n")
	b.WriteString("- Fontes:\n")
	for _, s := range t.Sources {
		fmt.Fprintf(b, "  - %s\n", s)
	}
	b.WriteString("\nProjeções em USD usam **exclusivamente** `Billed Duration` médio coletado no CloudWatch. Sem esse input, os totais permanecem `PENDING_AWS_RUN` — a calculadora tem testes com fixtures sintéticos que **não** entram neste relatório.\n\n")

	if len(in.Pricing) == 0 {
		fmt.Fprintf(b, "| Volume | Caminho | Ed25519 total | ML-DSA-65 total | Δ %% ML-DSA vs Ed25519 |\n")
		fmt.Fprintf(b, "| :--- | :--- | :--- | :--- | :--- |\n")
		for _, n := range []string{"1M", "10M", "100M"} {
			fmt.Fprintf(b, "| %s | Function URL | %s | %s | %s |\n", n, PendingAWS, PendingAWS, PendingAWS)
			fmt.Fprintf(b, "| %s | HTTP API + Authorizer + DynamoDB | %s | %s | %s |\n", n, PendingAWS, PendingAWS, PendingAWS)
		}
		b.WriteString("\n")
		return
	}
	for path, comps := range in.Pricing {
		fmt.Fprintf(b, "### Caminho `%s`\n\n", path)
		b.WriteString("| Volume | Compute Lambda | Requests Lambda | API Gateway | DynamoDB | Total Ed25519 | Total ML-DSA-65 | Δ % |\n")
		b.WriteString("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, c := range comps {
			fmt.Fprintf(b, "| %d | %s / %s | %s / %s | %s / %s | %s / %s | %s | %s | %.2f%% |\n",
				c.Requests,
				pricing.FormatUSD(c.Ed25519.LambdaComputeUSD), pricing.FormatUSD(c.MLDSA65.LambdaComputeUSD),
				pricing.FormatUSD(c.Ed25519.LambdaRequestsUSD), pricing.FormatUSD(c.MLDSA65.LambdaRequestsUSD),
				pricing.FormatUSD(c.Ed25519.APIGatewayUSD), pricing.FormatUSD(c.MLDSA65.APIGatewayUSD),
				pricing.FormatUSD(c.Ed25519.DynamoDBUSD), pricing.FormatUSD(c.MLDSA65.DynamoDBUSD),
				pricing.FormatUSD(c.Ed25519.TotalUSD), pricing.FormatUSD(c.MLDSA65.TotalUSD),
				c.PercentDiffMLDSAVsEd25519)
		}
		b.WriteString("\n")
	}
}

func writeSectionE(b *strings.Builder, in Input) {
	b.WriteString("## Seção E — Limitações, versões e reprodução\n\n")
	b.WriteString("### Limitações\n\n")
	b.WriteString("- Sem `tofu apply` e sem carga real, as seções B, C e D (totais) são `PENDING_AWS_RUN`.\n")
	b.WriteString("- Cenários `cold_start` do runner usam concorrência 1 e um intervalo; **não** forçam um novo execution environment. Cold start verdadeiro exige idle longo ou `UpdateFunctionConfiguration` (fora desta CLI).\n")
	b.WriteString("- Token ML-DSA-65 com JSON de 4 KB mede ~9883 B; a linha `Authorization: Bearer …` ~9905 B. Só reportar 431/403 da AWS depois de observar o status HTTP.\n")
	b.WriteString("- `duration_us` EMF mede a operação local (crypto ou DynamoDB), não o RTT HTTP nem o `Duration` da Lambda.\n")
	b.WriteString("- Simulação financeira ignora data transfer, CloudWatch Logs Insights, SSM e KMS. Usa só o 1º tier de preço.\n")
	b.WriteString("- Sign ML-DSA-65 varia com rejection sampling; não comparar payloads diferentes.\n\n")
	b.WriteString("### Versões (ferramenta Etapa 04)\n\n")
	fmt.Fprintf(b, "- Go: `%s` (`go.mod` 1.26.2)\n", in.GoVersion)
	fmt.Fprintf(b, "- Módulo: `%s`\n", in.Module)
	b.WriteString("- AWS SDK: `github.com/aws/aws-sdk-go-v2/config` e `service/cloudwatchlogs` (versões pinadas no `go.mod`)\n")
	b.WriteString("- Etapa 01 CIRCL: `github.com/cloudflare/circl v1.6.5` (benches locais)\n")
	b.WriteString("- Alvo Lambda: `provided.al2023`, `linux/arm64`, `CGO_ENABLED=0`\n\n")
	b.WriteString("### Como reproduzir a coleta real\n\n")
	b.WriteString("```bash\n")
	b.WriteString("# 1. Credenciais: SDK default chain. Nunca hardcode o nome do perfil.\n")
	b.WriteString("export AWS_PROFILE=<seu-perfil-de-experimento>\n")
	b.WriteString("export AWS_REGION=us-east-1\n\n")
	b.WriteString("# 2. Deploy Etapas 02 e 03 (após aprovação do Orquestrador), sem versionar URLs.\n")
	b.WriteString("make go-02-deploy\n")
	b.WriteString("cd go/03-apigw-lambda-authorizer && go run ./cmd/keygen -put -overwrite\n")
	b.WriteString("make go-03-deploy\n\n")
	b.WriteString("# 3. Copiar o exemplo e preencher outputs do tofu (arquivo gitignorado *.local.json).\n")
	b.WriteString("cp go/04-loadtest-analysis-report/configs/scenarios.example.json \\\n")
	b.WriteString("   go/04-loadtest-analysis-report/configs/scenarios.local.json\n\n")
	b.WriteString("# 4. Carga controlada (cliente) e coleta CloudWatch (servidor).\n")
	b.WriteString("make -C go/04-loadtest-analysis-report loadtest ARGS='-config configs/scenarios.local.json -out results/raw/loadtest.json'\n")
	b.WriteString("make -C go/04-loadtest-analysis-report collect ARGS='-config configs/scenarios.local.json -out results/raw/cloudwatch.json'\n")
	b.WriteString("make -C go/04-loadtest-analysis-report report ARGS='-local configs/local-benchmarks.json -client results/raw/loadtest.json -cloudwatch results/raw/cloudwatch.json -out results/raw/report.md'\n\n")
	b.WriteString("# 5. Destroy imediato (Function URL e HTTP API públicas).\n")
	b.WriteString("make go-02-destroy\n")
	b.WriteString("make go-03-destroy\n")
	b.WriteString("```\n\n")
}

func writeFinalTable(b *strings.Builder, in Input) {
	b.WriteString("## Tabela final obrigatória\n\n")
	b.WriteString("Tamanhos e latências de KeyGen/Sign/Verify vêm da **Seção A (local)**. `Lambda duration`, `Max memory` e `Estimated cost` só saem de `PENDING_AWS_RUN` depois de `cmd/collect` com `Billed Duration` real.\n\n")
	edS := in.Local.SizesBytes["ed25519"]
	pqS := in.Local.SizesBytes["mldsa65"]
	edL := in.Local.LatencyUSBenchMedian["ed25519"]
	pqL := in.Local.LatencyUSBenchMedian["mldsa65"]

	lambdaEd, lambdaPq := PendingAWS, PendingAWS
	memEd, memPq := PendingAWS, PendingAWS
	costEd, costPq := PendingAWS, PendingAWS
	// Stage 02 shares one Lambda for both algorithms, so REPORT Duration is mixed.
	// Per-algorithm Lambda duration / max memory stay pending. Cost is filled only
	// when the caller supplies billed duration already split by algorithm.
	if comps := in.Pricing["function_url_1024mb_sign"]; len(comps) > 0 {
		costEd = pricing.FormatUSD(comps[0].Ed25519.TotalUSD) + " / 1M req"
		costPq = pricing.FormatUSD(comps[0].MLDSA65.TotalUSD) + " / 1M req"
	}

	b.WriteString("| Indicador | Ed25519 | ML-DSA-65 |\n")
	b.WriteString("| :--- | :--- | :--- |\n")
	fmt.Fprintf(b, "| Key generation | %.1f µs (local) | %.1f µs (local) |\n", edL.KeyGen, pqL.KeyGen)
	fmt.Fprintf(b, "| Sign latency | %.1f µs @ 256 B (local) | %.1f µs @ 256 B (local) |\n", edL.Sign256, pqL.Sign256)
	fmt.Fprintf(b, "| Verify latency | %.1f µs @ 256 B (local) | %.1f µs @ 256 B (local) |\n", edL.Verify256, pqL.Verify256)
	fmt.Fprintf(b, "| Signature size | %d B | %d B |\n", edS.Signature, pqS.Signature)
	fmt.Fprintf(b, "| Public key size | %d B | %d B |\n", edS.PublicKey, pqS.PublicKey)
	fmt.Fprintf(b, "| Private key size | %d B | %d B |\n", edS.PrivateKey, pqS.PrivateKey)
	fmt.Fprintf(b, "| Token size | %d B @ 256 B payload | %d B @ 256 B payload |\n", edS.Token256, pqS.Token256)
	fmt.Fprintf(b, "| Lambda duration | %s | %s |\n", lambdaEd, lambdaPq)
	fmt.Fprintf(b, "| Max memory | %s | %s |\n", memEd, memPq)
	fmt.Fprintf(b, "| Estimated cost | %s | %s |\n", costEd, costPq)
	b.WriteString("\n")
}
