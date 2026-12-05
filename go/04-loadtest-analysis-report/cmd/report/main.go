package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"time"

	"loadtest-analysis-report/internal/cloudwatch"
	"loadtest-analysis-report/internal/pricing"
	"loadtest-analysis-report/internal/report"
	"loadtest-analysis-report/internal/runner"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)

	localPath := flag.String("local", "configs/local-benchmarks.json", "Etapa 01 local benchmark JSON")
	clientPath := flag.String("client", "", "optional client_http JSON from cmd/loadtest")
	cwPath := flag.String("cloudwatch", "", "optional lambda_cloudwatch JSON from cmd/collect")
	outPath := flag.String("out", "", "write Markdown (default: stdout)")
	flag.Parse()

	local, err := loadLocal(*localPath)
	if err != nil {
		log.Error("local", "err", err)
		os.Exit(2)
	}

	in := report.Input{
		GeneratedAt: time.Now().UTC(),
		GoVersion:   runtime.Version(),
		Module:      "loadtest-analysis-report",
		Local:       local,
		PriceTable:  pricing.DefaultUSEast1,
	}
	if *clientPath != "" {
		var c runner.Report
		if err := readJSON(*clientPath, &c); err != nil {
			log.Error("client", "err", err)
			os.Exit(2)
		}
		in.Client = &c
	}
	if *cwPath != "" {
		var cw cloudwatch.Report
		if err := readJSON(*cwPath, &cw); err != nil {
			log.Error("cloudwatch", "err", err)
			os.Exit(2)
		}
		in.CloudWatch = &cw
		in.Pricing = projectionsFromCloudWatch(cw)
	}

	md := report.Markdown(in)
	if *outPath == "" {
		fmt.Print(md)
		return
	}
	if err := os.WriteFile(*outPath, []byte(md), 0o600); err != nil {
		log.Error("write", "err", err)
		os.Exit(1)
	}
	log.Info("wrote_markdown", "path", *outPath)
}

func loadLocal(path string) (report.LocalBenchmarks, error) {
	var loc report.LocalBenchmarks
	if err := readJSON(path, &loc); err != nil {
		return loc, err
	}
	return loc, nil
}

func readJSON(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

// projectionsFromCloudWatch only emits USD totals when each algorithm has its
// own billed duration. Mixed Function URL REPORT lines (one Lambda, two algs)
// are not split here — that would invent per-algorithm Duration.
func projectionsFromCloudWatch(cw cloudwatch.Report) map[string][]pricing.Comparison {
	edAuth := billed(cw, "stage03-authorizer-ed25519")
	pqAuth := billed(cw, "stage03-authorizer-mldsa65")
	api := billed(cw, "stage03-api")
	if edAuth.ok && pqAuth.ok && api.ok {
		ed := pricing.Input{
			Algorithm: "ed25519",
			Path:      "apigw_auth_post",
			Lambdas: []pricing.LambdaComponent{
				{Name: "authorizer", MemoryMB: int(edAuth.mem), MeanBilledDurationMS: edAuth.ms, InvocationsPerRequest: 1},
				{Name: "api", MemoryMB: int(api.mem), MeanBilledDurationMS: api.ms, InvocationsPerRequest: 1},
			},
			APIGatewayRequestsPerRequest: 1,
			DynamoDBWritesPerRequest:     1,
		}
		pq := ed
		pq.Algorithm = "mldsa65"
		pq.Lambdas[0] = pricing.LambdaComponent{Name: "authorizer", MemoryMB: int(pqAuth.mem), MeanBilledDurationMS: pqAuth.ms, InvocationsPerRequest: 1}
		return map[string][]pricing.Comparison{
			"apigw_auth_post": pricing.Compare(pricing.DefaultUSEast1, ed, pq),
		}
	}
	return nil
}

type billedSnap struct {
	ok  bool
	ms  float64
	mem float64
}

func billed(cw cloudwatch.Report, label string) billedSnap {
	for _, fn := range cw.Functions {
		if fn.Label == label && fn.BilledDurationMS.N > 0 && fn.BilledDurationMS.Mean > 0 {
			mem := fn.MemorySizeMB
			if mem == 0 {
				mem = 1024
			}
			return billedSnap{ok: true, ms: fn.BilledDurationMS.Mean, mem: mem}
		}
	}
	return billedSnap{}
}
