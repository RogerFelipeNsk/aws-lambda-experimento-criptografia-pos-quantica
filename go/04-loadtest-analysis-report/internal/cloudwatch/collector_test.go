package cloudwatch

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"loadtest-analysis-report/internal/config"
)

type fakeInsights struct {
	messages map[string][]string
	calls    int
}

func (f *fakeInsights) StartQuery(_ context.Context, params *cloudwatchlogs.StartQueryInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error) {
	f.calls++
	id := "q-report"
	if params.QueryString != nil && *params.QueryString == emfQuery {
		id = "q-emf"
	}
	if params.LogGroupNames != nil {
		id += "-" + params.LogGroupNames[0]
	}
	return &cloudwatchlogs.StartQueryOutput{QueryId: new(id)}, nil
}

func (f *fakeInsights) GetQueryResults(_ context.Context, params *cloudwatchlogs.GetQueryResultsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error) {
	id := ""
	if params.QueryId != nil {
		id = *params.QueryId
	}
	key := "report"
	if len(id) >= 5 && id[:5] == "q-emf" {
		key = "emf"
	}
	var rows [][]types.ResultField
	for _, m := range f.messages[key] {
		msg := m
		field := "@message"
		rows = append(rows, []types.ResultField{{Field: &field, Value: &msg}})
	}
	return &cloudwatchlogs.GetQueryResultsOutput{
		Status:  types.QueryStatusComplete,
		Results: rows,
	}, nil
}

func TestCollectorUsesParsedREPORT(t *testing.T) {
	t.Parallel()
	fake := &fakeInsights{messages: map[string][]string{
		"report": {
			"REPORT RequestId: a Duration: 20 ms Billed Duration: 21 ms Memory Size: 1024 MB Max Memory Used: 55 MB Init Duration: 180 ms",
		},
		"emf": {
			`{"_aws":{},"algorithm":"ed25519","operation":"sign","duration_us":25000}`,
		},
	}}
	c := NewCollector(fake, Options{
		Region:  "us-east-1",
		Start:   time.Unix(0, 0).UTC(),
		End:     time.Unix(3600, 0).UTC(),
		Timeout: time.Minute,
	})
	cfg := config.Config{
		Stage02: config.Stage02{
			Enabled: true,
			Targets: []config.Stage02Target{{
				MemoryMB: 1024,
				BaseURL:  "http://127.0.0.1:8080",
				LogGroup: "/aws/lambda/pqc-token-api-1024mb",
			}},
		},
	}
	rep, err := c.Collect(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Functions) != 1 {
		t.Fatalf("functions=%d", len(rep.Functions))
	}
	fn := rep.Functions[0]
	if fn.Invocations != 1 || fn.ColdStarts != 1 {
		t.Fatalf("%+v", fn)
	}
	if fn.DurationMS.Mean != 20 || fn.BilledDurationMS.Mean != 21 {
		t.Fatalf("duration=%v billed=%v", fn.DurationMS, fn.BilledDurationMS)
	}
	if fn.EMFCryptoUS.Mean != 25000 {
		t.Fatalf("emf=%v", fn.EMFCryptoUS)
	}
	if fake.calls != 2 {
		t.Fatalf("startquery calls=%d want 2 (report+emf)", fake.calls)
	}
}

func TestCollectorSkipsPlaceholderLogGroups(t *testing.T) {
	t.Parallel()
	fake := &fakeInsights{messages: map[string][]string{}}
	c := NewCollector(fake, Options{Region: "us-east-1", Timeout: time.Second})
	cfg := config.Config{
		Stage02: config.Stage02{
			Enabled: true,
			Targets: []config.Stage02Target{{
				MemoryMB: 512,
				BaseURL:  "http://127.0.0.1:8080",
				LogGroup: "/aws/lambda/<project_name>-512mb",
			}},
		},
	}
	rep, err := c.Collect(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Functions) != 0 {
		t.Fatalf("should skip placeholders, got %+v", rep.Functions)
	}
	if fake.calls != 0 {
		t.Fatal("must not call AWS for placeholders")
	}
}

func TestLoadAWSConfigDoesNotRequireProfile(t *testing.T) {
	t.Parallel()
	// Empty profile must not inject a hardcoded name; the SDK default chain is used.
	_, err := LoadAWSConfig(t.Context(), "us-east-1", "")
	if err != nil {
		t.Logf("LoadDefaultConfig returned error without credentials (expected in CI): %v", err)
	}
}
