package pricing

import (
	"math"
	"testing"
)

func almost(a, b, eps float64) bool { return math.Abs(a-b) <= eps }

func TestProjectLambdaOnly1M(t *testing.T) {
	t.Parallel()
	// 1M requests, 512 MB, 100 ms billed, ARM64, no API Gateway.
	// GB-s = 1e6 * (512/1024) * 0.1 = 50_000
	// compute = 50_000 * 0.0000133334 = 0.66667
	// requests = 0.20
	in := Input{
		Algorithm: "ed25519",
		Path:      "function_url",
		Lambdas: []LambdaComponent{{
			Name:                  "token-api",
			MemoryMB:              512,
			MeanBilledDurationMS:  100,
			InvocationsPerRequest: 1,
		}},
	}
	got := Project(DefaultUSEast1, in, 1_000_000)
	if !almost(got.GBSeconds, 50_000, 1e-6) {
		t.Fatalf("gb-s=%v", got.GBSeconds)
	}
	if !almost(got.LambdaComputeUSD, 0.66667, 1e-5) {
		t.Fatalf("compute=%v", got.LambdaComputeUSD)
	}
	if !almost(got.LambdaRequestsUSD, 0.20, 1e-12) {
		t.Fatalf("requests=%v", got.LambdaRequestsUSD)
	}
	if got.APIGatewayUSD != 0 || got.DynamoDBUSD != 0 {
		t.Fatalf("extras should be 0: %+v", got)
	}
	if !almost(got.TotalUSD, 0.86667, 1e-5) {
		t.Fatalf("total=%v", got.TotalUSD)
	}
}

func TestProjectScalesLinearly(t *testing.T) {
	t.Parallel()
	in := Input{
		Lambdas: []LambdaComponent{{MemoryMB: 1024, MeanBilledDurationMS: 50, InvocationsPerRequest: 1}},
	}
	one := Project(DefaultUSEast1, in, 1_000_000)
	ten := Project(DefaultUSEast1, in, 10_000_000)
	if !almost(ten.TotalUSD, one.TotalUSD*10, 1e-9) {
		t.Fatalf("1M=%v 10M=%v", one.TotalUSD, ten.TotalUSD)
	}
}

func TestProjectStage03AuthenticatedPOST(t *testing.T) {
	t.Parallel()
	// Authorizer 1024 MB × 20 ms + API 1024 MB × 30 ms + 1 HTTP API + 1 WRU, 1M req.
	in := Input{
		Algorithm: "ed25519",
		Path:      "apigw_auth_post",
		Lambdas: []LambdaComponent{
			{Name: "authorizer", MemoryMB: 1024, MeanBilledDurationMS: 20, InvocationsPerRequest: 1},
			{Name: "api", MemoryMB: 1024, MeanBilledDurationMS: 30, InvocationsPerRequest: 1},
		},
		APIGatewayRequestsPerRequest: 1,
		DynamoDBWritesPerRequest:     1,
	}
	got := Project(DefaultUSEast1, in, 1_000_000)
	// GB-s = 1e6*(20/1000 + 30/1000) = 50_000
	if !almost(got.GBSeconds, 50_000, 1e-6) {
		t.Fatalf("gb-s=%v", got.GBSeconds)
	}
	if !almost(got.LambdaComputeUSD, 0.66667, 1e-5) {
		t.Fatalf("compute=%v", got.LambdaComputeUSD)
	}
	if !almost(got.LambdaRequestsUSD, 0.40, 1e-12) { // 2 invocations × $0.20/M
		t.Fatalf("lambda req=%v", got.LambdaRequestsUSD)
	}
	if !almost(got.APIGatewayUSD, 1.00, 1e-12) {
		t.Fatalf("apigw=%v", got.APIGatewayUSD)
	}
	if !almost(got.DynamoDBUSD, 0.625, 1e-12) {
		t.Fatalf("ddb=%v", got.DynamoDBUSD)
	}
}

func TestComparePercent(t *testing.T) {
	t.Parallel()
	ed := Input{Path: "function_url", Lambdas: []LambdaComponent{{MemoryMB: 512, MeanBilledDurationMS: 10, InvocationsPerRequest: 1}}}
	pq := Input{Path: "function_url", Lambdas: []LambdaComponent{{MemoryMB: 512, MeanBilledDurationMS: 20, InvocationsPerRequest: 1}}}
	cs := Compare(DefaultUSEast1, ed, pq)
	if len(cs) != 3 {
		t.Fatalf("len=%d", len(cs))
	}
	if cs[0].Requests != 1_000_000 || cs[1].Requests != 10_000_000 || cs[2].Requests != 100_000_000 {
		t.Fatalf("volumes %+v", cs)
	}
	// Compute doubles; request charge is identical, so percent < 100.
	if cs[0].PercentDiffMLDSAVsEd25519 <= 0 {
		t.Fatalf("expected ML-DSA more expensive, got %v", cs[0].PercentDiffMLDSAVsEd25519)
	}
	edOnly := Project(DefaultUSEast1, ed, 1_000_000)
	pqOnly := Project(DefaultUSEast1, pq, 1_000_000)
	want := (pqOnly.TotalUSD - edOnly.TotalUSD) / edOnly.TotalUSD * 100
	if !almost(cs[0].PercentDiffMLDSAVsEd25519, want, 1e-9) {
		t.Fatalf("pct=%v want=%v", cs[0].PercentDiffMLDSAVsEd25519, want)
	}
}

func TestFreeTierExcluded(t *testing.T) {
	t.Parallel()
	if !DefaultUSEast1.FreeTierExcluded {
		t.Fatal("free tier must be excluded")
	}
	if DefaultUSEast1.Architecture != "arm64" {
		t.Fatal(DefaultUSEast1.Architecture)
	}
	if DefaultUSEast1.Region != "us-east-1" {
		t.Fatal(DefaultUSEast1.Region)
	}
}

func TestProjectZeroBilledIsZeroCompute(t *testing.T) {
	t.Parallel()
	in := Input{Lambdas: []LambdaComponent{{MemoryMB: 512, MeanBilledDurationMS: 0, InvocationsPerRequest: 1}}}
	got := Project(DefaultUSEast1, in, 1_000_000)
	if got.LambdaComputeUSD != 0 || got.GBSeconds != 0 {
		t.Fatalf("%+v", got)
	}
	if got.LambdaRequestsUSD != 0.20 {
		t.Fatalf("requests still billed: %v", got.LambdaRequestsUSD)
	}
}
