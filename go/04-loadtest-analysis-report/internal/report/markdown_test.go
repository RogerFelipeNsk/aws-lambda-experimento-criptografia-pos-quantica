package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"loadtest-analysis-report/internal/pricing"
	"loadtest-analysis-report/internal/runner"
)

func sampleLocal() LocalBenchmarks {
	return LocalBenchmarks{
		Source: "go/01-crypto-benchmark (make go-01-bench, count=5)",
		Note:   "Microbenchmarks locais. Nao sao Duration da AWS Lambda.",
		Environment: LocalEnv{
			Go: "go1.26.2", OS: "darwin", Arch: "arm64",
			CPU: "Apple M1 Pro (10 logical)", CIRCL: "v1.6.5",
		},
		SizesBytes: map[string]LocalSizes{
			"ed25519": {PublicKey: 32, PrivateKey: 64, Signature: 64, Token256: 437, Token1024: 1461, Token4096: 5557},
			"mldsa65": {PublicKey: 1952, PrivateKey: 4032, Signature: 3309, Token256: 4763, Token1024: 5787, Token4096: 9883},
		},
		LatencyUSBenchMedian: map[string]LocalLatencyUS{
			"ed25519": {KeyGen: 16.1, Sign256: 20.0, Sign1024: 21.3, Sign4096: 25.5, Verify256: 43.7, Verify1024: 44.2, Verify4096: 46.4},
			"mldsa65": {KeyGen: 156, Sign256: 86.1, Sign1024: 548, Sign4096: 206, Verify256: 47.8, Verify1024: 48.8, Verify4096: 56.1},
		},
	}
}

func TestLocalBenchmarksFileMatchesSectionA(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "local-benchmarks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var loc LocalBenchmarks
	if err := json.Unmarshal(raw, &loc); err != nil {
		t.Fatal(err)
	}
	if loc.SizesBytes["ed25519"].Signature != 64 || loc.SizesBytes["mldsa65"].Signature != 3309 {
		t.Fatalf("sizes %+v", loc.SizesBytes)
	}
	md := Markdown(Input{Local: loc, PriceTable: pricing.DefaultUSEast1})
	if !strings.Contains(md, PendingAWS) {
		t.Fatal("file-backed report must still mark AWS as pending")
	}
}

func TestMarkdownPendingAWS(t *testing.T) {
	t.Parallel()
	md := Markdown(Input{
		GeneratedAt: time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC),
		GoVersion:   "go1.26.2",
		Module:      "loadtest-analysis-report",
		Local:       sampleLocal(),
		PriceTable:  pricing.DefaultUSEast1,
	})
	for _, want := range []string{
		"Seção A", "Seção B", "Seção C", "Seção D", "Seção E",
		"Tabela final obrigatória",
		"| Key generation |",
		"| Sign latency |",
		"| Verify latency |",
		"| Signature size |",
		"| Public key size |",
		"| Private key size |",
		"| Token size |",
		"| Lambda duration |",
		"| Max memory |",
		"| Estimated cost |",
		PendingAWS,
		"16.1 µs (local)",
		"156.0 µs (local)",
		"64 B",
		"3309 B",
		"437 B",
		"4763 B",
		"free_tier_excluded=true",
		"us-east-1",
		"arm64",
		"0.0000133334",
		"AWS_PROFILE",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Count(md, PendingAWS) < 6 {
		t.Fatalf("expected several PENDING_AWS_RUN markers, got %d", strings.Count(md, PendingAWS))
	}
	// Must not present a dollar total as an AWS measurement when pricing is absent.
	if strings.Contains(md, "$0.86667") || strings.Contains(md, "Lambda duration | 12") {
		t.Fatal("invented AWS numbers")
	}
}

func TestMarkdownDoesNotLeakTokens(t *testing.T) {
	t.Parallel()
	md := Markdown(Input{
		Local: sampleLocal(),
		Client: &runner.Report{
			Kind: "client_http",
			Results: []runner.Result{{
				Scenario: runner.Scenario{Name: "s02-warm-sign-ed25519-512mb-256B-c1", Stage: "02", Algorithm: "ed25519", Operation: "sign", MemoryMB: 512, PayloadBytes: 256, Concurrency: 1},
				Stats:    runner.HTTPStats{Invocations: 2, Errors: 0},
			}},
		},
	})
	if strings.Contains(md, "ed25519.aaa") || strings.Contains(strings.ToLower(md), "eyj") {
		t.Fatal("token-like material in report")
	}
}

func TestMarkdownWithPricingFillsCostOnly(t *testing.T) {
	t.Parallel()
	ed := pricing.Input{Path: "function_url", Lambdas: []pricing.LambdaComponent{{MemoryMB: 1024, MeanBilledDurationMS: 10, InvocationsPerRequest: 1}}}
	pq := pricing.Input{Path: "function_url", Lambdas: []pricing.LambdaComponent{{MemoryMB: 1024, MeanBilledDurationMS: 20, InvocationsPerRequest: 1}}}
	md := Markdown(Input{
		Local:      sampleLocal(),
		PriceTable: pricing.DefaultUSEast1,
		Pricing:    map[string][]pricing.Comparison{"function_url_1024mb_sign": pricing.Compare(pricing.DefaultUSEast1, ed, pq)},
	})
	if !strings.Contains(md, "/ 1M req") {
		t.Fatal("expected cost from billed-duration projection")
	}
	// Mixed REPORT still does not invent per-algorithm Duration in the table.
	if strings.Contains(md, "| Lambda duration | 10.000 ms") {
		t.Fatal("must not copy mixed Duration into per-algorithm cells")
	}
}
