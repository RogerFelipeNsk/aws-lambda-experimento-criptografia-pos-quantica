// Package pricing projects AWS ARM64 costs from measured Billed Duration.
// Unit prices are public list rates; totals must not be presented as a bill.
package pricing

import "fmt"

// Table is an explicit, dated snapshot of public list prices.
type Table struct {
	Region                      string   `json:"region"`
	Architecture                string   `json:"architecture"`
	RetrievedOn                 string   `json:"retrieved_on"`
	FreeTierExcluded            bool     `json:"free_tier_excluded"`
	LambdaComputePerGBSecond    float64  `json:"lambda_compute_per_gb_second_usd"`
	LambdaRequestsPerMillion    float64  `json:"lambda_requests_per_million_usd"`
	HTTPAPIRequestsPerMillion   float64  `json:"http_api_requests_per_million_usd"`
	DynamoDBWritesPerMillionWRU float64  `json:"dynamodb_writes_per_million_wru_usd"`
	DynamoDBReadsPerMillionRRU  float64  `json:"dynamodb_reads_per_million_rru_usd"`
	VolumeTiersIgnored          bool     `json:"volume_tiers_ignored"`
	Sources                     []string `json:"sources"`
	Notes                       []string `json:"notes"`
}

// DefaultUSEast1 is the first-tier public list used by this experiment.
// Retrieved 2026-12-05 from AWS public pricing pages.
var DefaultUSEast1 = Table{
	Region:                      "us-east-1",
	Architecture:                "arm64",
	RetrievedOn:                 "2026-12-05",
	FreeTierExcluded:            true,
	LambdaComputePerGBSecond:    0.0000133334,
	LambdaRequestsPerMillion:    0.20,
	HTTPAPIRequestsPerMillion:   1.00,
	DynamoDBWritesPerMillionWRU: 0.625,
	DynamoDBReadsPerMillionRRU:  0.125,
	VolumeTiersIgnored:          true,
	Sources: []string{
		"https://aws.amazon.com/lambda/pricing/",
		"https://aws.amazon.com/api-gateway/pricing/",
		"https://aws.amazon.com/dynamodb/pricing/on-demand/",
	},
	Notes: []string{
		"Lambda ARM64 first duration tier (up to 7.5 billion GB-seconds/month): $0.0000133334 per GB-second. Example on the Lambda pricing page uses this rate for ARM in us-east-1.",
		"Lambda requests: $0.20 per million, architecture-independent in us-east-1.",
		"API Gateway HTTP API: $1.00 per million for the first 300 million requests/month. 100 million stays in this tier. Data transfer out is excluded.",
		"DynamoDB Standard on-demand, us-east-1: $0.625 per million WRU, $0.125 per million RRU. Assumption: 1 WRU per PutItem < 1 KB, 1 RRU per strongly consistent GetItem < 4 KB.",
		"Free tier is excluded so 1M/10M/100M comparisons are scale-fair.",
		"Billed Duration is rounded up to 1 ms by Lambda; pass the CloudWatch mean billed duration, do not invent it.",
	},
}

// LambdaComponent is one billed function in the request path.
type LambdaComponent struct {
	Name                  string  `json:"name"`
	MemoryMB              int     `json:"memory_mb"`
	MeanBilledDurationMS  float64 `json:"mean_billed_duration_ms"`
	InvocationsPerRequest float64 `json:"invocations_per_request"`
}

// Input is one algorithm's cost model for a given path (Function URL or HTTP API).
type Input struct {
	Algorithm                    string            `json:"algorithm"`
	Path                         string            `json:"path"`
	Lambdas                      []LambdaComponent `json:"lambdas"`
	APIGatewayRequestsPerRequest float64           `json:"apigateway_requests_per_request"`
	DynamoDBWritesPerRequest     float64           `json:"dynamodb_writes_per_request"`
	DynamoDBReadsPerRequest      float64           `json:"dynamodb_reads_per_request"`
}

// Breakdown is the USD split for a request volume.
type Breakdown struct {
	Requests          int64   `json:"requests"`
	GBSeconds         float64 `json:"gb_seconds"`
	LambdaComputeUSD  float64 `json:"lambda_compute_usd"`
	LambdaRequestsUSD float64 `json:"lambda_requests_usd"`
	APIGatewayUSD     float64 `json:"api_gateway_usd"`
	DynamoDBUSD       float64 `json:"dynamodb_usd"`
	TotalUSD          float64 `json:"total_usd"`
}

// Comparison is Ed25519 vs ML-DSA-65 at one volume.
type Comparison struct {
	Requests                  int64     `json:"requests"`
	Path                      string    `json:"path"`
	Ed25519                   Breakdown `json:"ed25519"`
	MLDSA65                   Breakdown `json:"mldsa65"`
	PercentDiffMLDSAVsEd25519 float64   `json:"percent_diff_mldsa65_vs_ed25519"`
}

var StandardVolumes = []int64{1_000_000, 10_000_000, 100_000_000}

// Project computes the USD breakdown for one input and one volume.
func Project(table Table, in Input, requests int64) Breakdown {
	var gb float64
	var lambdaInv float64
	req := float64(requests)
	for _, c := range in.Lambdas {
		inv := c.InvocationsPerRequest
		if inv == 0 {
			inv = 1
		}
		lambdaInv += inv
		gb += req * inv * (float64(c.MemoryMB) / 1024.0) * (c.MeanBilledDurationMS / 1000.0)
	}
	out := Breakdown{
		Requests:          requests,
		GBSeconds:         gb,
		LambdaComputeUSD:  gb * table.LambdaComputePerGBSecond,
		LambdaRequestsUSD: req * lambdaInv * table.LambdaRequestsPerMillion / 1_000_000.0,
		APIGatewayUSD:     req * in.APIGatewayRequestsPerRequest * table.HTTPAPIRequestsPerMillion / 1_000_000.0,
		DynamoDBUSD: req*in.DynamoDBWritesPerRequest*table.DynamoDBWritesPerMillionWRU/1_000_000.0 +
			req*in.DynamoDBReadsPerRequest*table.DynamoDBReadsPerMillionRRU/1_000_000.0,
	}
	out.TotalUSD = out.LambdaComputeUSD + out.LambdaRequestsUSD + out.APIGatewayUSD + out.DynamoDBUSD
	return out
}

// Compare returns the three standard volumes for a pair of algorithm inputs.
func Compare(table Table, ed25519, mldsa65 Input) []Comparison {
	out := make([]Comparison, 0, len(StandardVolumes))
	for _, n := range StandardVolumes {
		c := Comparison{
			Requests: n,
			Path:     ed25519.Path,
			Ed25519:  Project(table, ed25519, n),
			MLDSA65:  Project(table, mldsa65, n),
		}
		if c.Ed25519.TotalUSD != 0 {
			c.PercentDiffMLDSAVsEd25519 = (c.MLDSA65.TotalUSD - c.Ed25519.TotalUSD) / c.Ed25519.TotalUSD * 100
		}
		out = append(out, c)
	}
	return out
}

// FormatUSD renders a USD amount with four decimal places (millions of requests still need sub-cent resolution at 1M).
func FormatUSD(v float64) string {
	return fmt.Sprintf("$%.4f", v)
}
