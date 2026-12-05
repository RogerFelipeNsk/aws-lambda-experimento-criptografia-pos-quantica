package cloudwatch

import (
	"math"
	"testing"
)

func TestParseReportLineWarm(t *testing.T) {
	t.Parallel()
	line := "REPORT RequestId: 6b5a5e2e-1234-5678-9abc-def012345678\tDuration: 12.34 ms\tBilled Duration: 13 ms\tMemory Size: 512 MB\tMax Memory Used: 48 MB"
	got, ok := ParseReportLine(line)
	if !ok {
		t.Fatal("parse failed")
	}
	if got.RequestID != "6b5a5e2e-1234-5678-9abc-def012345678" {
		t.Fatalf("id=%s", got.RequestID)
	}
	if math.Abs(got.DurationMS-12.34) > 1e-9 {
		t.Fatalf("duration=%v", got.DurationMS)
	}
	if got.BilledDurationMS != 13 {
		t.Fatalf("billed=%v", got.BilledDurationMS)
	}
	if got.MemorySizeMB != 512 || got.MaxMemoryUsedMB != 48 {
		t.Fatalf("mem size=%v used=%v", got.MemorySizeMB, got.MaxMemoryUsedMB)
	}
	if got.HasInit {
		t.Fatal("warm line must not have Init Duration")
	}
}

func TestParseReportLineCold(t *testing.T) {
	t.Parallel()
	line := "REPORT RequestId: 11111111-2222-3333-4444-555555555555 Duration: 123.45 ms Billed Duration: 124 ms Memory Size: 1024 MB Max Memory Used: 89 MB Init Duration: 234.56 ms"
	got, ok := ParseReportLine(line)
	if !ok {
		t.Fatal("parse failed")
	}
	if math.Abs(got.DurationMS-123.45) > 1e-9 {
		t.Fatalf("duration=%v (must not be billed or init)", got.DurationMS)
	}
	if got.BilledDurationMS != 124 {
		t.Fatalf("billed=%v", got.BilledDurationMS)
	}
	if !got.HasInit || math.Abs(got.InitDurationMS-234.56) > 1e-9 {
		t.Fatalf("init=%v has=%v", got.InitDurationMS, got.HasInit)
	}
}

func TestParseReportLineXRay(t *testing.T) {
	t.Parallel()
	line := "REPORT RequestId: aaaa Duration: 1.5 ms Billed Duration: 2 ms Memory Size: 2048 MB Max Memory Used: 70 MB XRAY TraceId: 1-abc SegmentId: def Sampled: true"
	got, ok := ParseReportLine(line)
	if !ok {
		t.Fatal("parse failed")
	}
	if got.DurationMS != 1.5 || got.BilledDurationMS != 2 || got.MaxMemoryUsedMB != 70 {
		t.Fatalf("%+v", got)
	}
}

func TestParseReportLineTimeout(t *testing.T) {
	t.Parallel()
	got, ok := ParseReportLine("2026-12-05T12:00:00.000Z Task timed out after 10.00 seconds")
	if !ok || !got.Timeout {
		t.Fatalf("%+v ok=%v", got, ok)
	}
}

func TestParseReportLineRejectsHTTP(t *testing.T) {
	t.Parallel()
	if _, ok := ParseReportLine(`{"msg":"token_operation","duration_us":20}`); ok {
		t.Fatal("must not parse slog HTTP/crypto lines as REPORT")
	}
}

func TestParseEMFCryptoVsDynamo(t *testing.T) {
	t.Parallel()
	cryptoLine := `{"_aws":{"Timestamp":1,"CloudWatchMetrics":[]},"algorithm":"ed25519","operation":"sign","result":"ok","duration_us":21000}`
	m, ok := ParseEMFLine(cryptoLine)
	if !ok || m.Kind != "crypto" || m.DurationUs != 21000 {
		t.Fatalf("%+v ok=%v", m, ok)
	}
	dynLine := `{"_aws":{"Timestamp":1,"CloudWatchMetrics":[]},"algorithm":"mldsa65","operation":"put","result":"ok","duration_us":1500}`
	m, ok = ParseEMFLine(dynLine)
	if !ok || m.Kind != "dynamodb" {
		t.Fatalf("%+v ok=%v", m, ok)
	}
	if _, ok := ParseEMFLine(`{"msg":"not emf"}`); ok {
		t.Fatal("non-EMF")
	}
}

func TestAggregateSeparatesColdAndEMF(t *testing.T) {
	t.Parallel()
	reports := []string{
		"REPORT RequestId: a Duration: 10 ms Billed Duration: 10 ms Memory Size: 512 MB Max Memory Used: 40 MB Init Duration: 200 ms",
		"REPORT RequestId: b Duration: 12 ms Billed Duration: 13 ms Memory Size: 512 MB Max Memory Used: 42 MB",
	}
	emf := []string{
		`{"_aws":{},"algorithm":"ed25519","operation":"sign","duration_us":1000}`,
		`{"_aws":{},"algorithm":"ed25519","operation":"put","duration_us":2000}`,
	}
	s := Aggregate("/aws/lambda/example", "stage02-512mb", "02", reports, emf)
	if s.Invocations != 2 || s.ColdStarts != 1 {
		t.Fatalf("inv=%d cold=%d", s.Invocations, s.ColdStarts)
	}
	if s.DurationMS.Mean != 11 {
		t.Fatalf("duration mean=%v", s.DurationMS.Mean)
	}
	if s.InitDurationMS.N != 1 || s.InitDurationMS.Mean != 200 {
		t.Fatalf("init=%+v", s.InitDurationMS)
	}
	if s.EMFCryptoUS.N != 1 || s.EMFDynamoDBUS.N != 1 {
		t.Fatalf("emf crypto=%+v dynamo=%+v", s.EMFCryptoUS, s.EMFDynamoDBUS)
	}
}
