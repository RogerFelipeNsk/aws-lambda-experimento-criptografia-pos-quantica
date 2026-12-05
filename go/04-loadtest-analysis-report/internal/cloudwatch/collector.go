// Package cloudwatch parses Lambda REPORT lines and EMF metrics, and optionally
// queries CloudWatch Logs Insights via aws-sdk-go-v2.
package cloudwatch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"

	"loadtest-analysis-report/internal/config"
	"loadtest-analysis-report/internal/stats"
)

var (
	errQueryFailed  = errors.New("cloudwatch logs insights query failed")
	errQueryTimeout = errors.New("cloudwatch logs insights query timed out")
)

const (
	reportQuery = `fields @timestamp, @message, @duration, @billedDuration, @maxMemoryUsed, @initDuration, @memorySize, @type
| filter @type = "REPORT" or @message like /Task timed out/
| sort @timestamp asc
| limit 10000`

	emfQuery = `fields @timestamp, @message
| filter @message like /"_aws"/
| sort @timestamp asc
| limit 10000`
)

// InsightsAPI is the CloudWatch Logs Insights surface used by Collector.
type InsightsAPI interface {
	StartQuery(ctx context.Context, params *cloudwatchlogs.StartQueryInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.StartQueryOutput, error)
	GetQueryResults(ctx context.Context, params *cloudwatchlogs.GetQueryResultsInput, optFns ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetQueryResultsOutput, error)
}

// Options configure a collection run.
type Options struct {
	Region  string
	Profile string // optional; empty means the SDK default chain (AWS_PROFILE, env, IMDS)
	Start   time.Time
	End     time.Time
	Timeout time.Duration
}

// FunctionSnapshot is aggregated Lambda telemetry for one log group.
// It must never be mixed with client HTTP latency.
type FunctionSnapshot struct {
	LogGroup         string                   `json:"log_group"`
	Label            string                   `json:"label"`
	Stage            string                   `json:"stage"`
	Invocations      int                      `json:"invocations"`
	Timeouts         int                      `json:"timeouts"`
	ColdStarts       int                      `json:"cold_starts"`
	DurationMS       stats.Summary            `json:"duration_ms"`
	BilledDurationMS stats.Summary            `json:"billed_duration_ms"`
	InitDurationMS   stats.Summary            `json:"init_duration_ms"`
	MaxMemoryUsedMB  stats.Summary            `json:"max_memory_used_mb"`
	MemorySizeMB     float64                  `json:"memory_size_mb,omitzero"`
	EMFCryptoUS      stats.Summary            `json:"emf_crypto_duration_us"`
	EMFDynamoDBUS    stats.Summary            `json:"emf_dynamodb_duration_us"`
	EMFByOperation   map[string]stats.Summary `json:"emf_by_operation,omitempty"`
	Source           string                   `json:"source"`
}

// Report is the CloudWatch artifact written to results/raw/.
type Report struct {
	Kind      string             `json:"kind"`
	Generated time.Time          `json:"generated_at"`
	Region    string             `json:"region"`
	Start     time.Time          `json:"window_start"`
	End       time.Time          `json:"window_end"`
	Functions []FunctionSnapshot `json:"functions"`
	Warnings  []string           `json:"warnings,omitempty"`
}

// Collector talks to Logs Insights and parses REPORT + EMF locally.
type Collector struct {
	api InsightsAPI
	opt Options
}

// NewCollector wraps an Insights client.
func NewCollector(api InsightsAPI, opt Options) *Collector {
	if opt.Timeout <= 0 {
		opt.Timeout = 2 * time.Minute
	}
	return &Collector{api: api, opt: opt}
}

// LoadAWSConfig uses the SDK default chain. Profile is applied only when non-empty
// (from -profile or the caller's environment). No profile name is hardcoded.
func LoadAWSConfig(ctx context.Context, region, profile string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	return awsconfig.LoadDefaultConfig(ctx, opts...)
}

// NewFromConfig builds a Collector on the real AWS client.
func NewFromConfig(awsCfg aws.Config, opt Options) *Collector {
	return NewCollector(cloudwatchlogs.NewFromConfig(awsCfg), opt)
}

// Collect queries every non-placeholder log group in cfg.
func (c *Collector) Collect(ctx context.Context, cfg config.Config) (Report, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, c.opt.Timeout, errQueryTimeout)
	defer cancel()

	start, end := c.opt.Start, c.opt.End
	if end.IsZero() {
		end = time.Now().UTC()
	}
	if start.IsZero() {
		start = end.Add(-2 * time.Hour)
	}

	rep := Report{
		Kind:      "lambda_cloudwatch",
		Generated: time.Now().UTC(),
		Region:    c.opt.Region,
		Start:     start,
		End:       end,
		Warnings: []string{
			"Lambda Duration / Init Duration / Max Memory Used are NOT client HTTP latency",
			"EMF duration_us is crypto (sign/verify/issue/authorize) or DynamoDB (put/get), still not HTTP RTT",
		},
	}

	type named struct {
		label, stage, group string
	}
	var groups []named
	if cfg.Stage02.Enabled {
		for _, t := range cfg.Stage02.Targets {
			groups = append(groups, named{
				label: fmt.Sprintf("stage02-%dmb", t.MemoryMB),
				stage: "02",
				group: t.LogGroup,
			})
		}
	}
	if cfg.Stage03.Enabled {
		lg := cfg.Stage03.LogGroups
		groups = append(groups,
			named{label: "stage03-issuer", stage: "03", group: lg.Issuer},
			named{label: "stage03-authorizer-ed25519", stage: "03", group: lg.AuthorizerEd25519},
			named{label: "stage03-authorizer-mldsa65", stage: "03", group: lg.AuthorizerMLDSA65},
			named{label: "stage03-api", stage: "03", group: lg.API},
		)
	}

	for _, g := range groups {
		if config.PlaceholderLogGroup(g.group) {
			rep.Warnings = append(rep.Warnings, "skipping placeholder log group for "+g.label)
			continue
		}
		snap, err := c.collectGroup(ctx, g.group, g.label, g.stage, start, end)
		if err != nil {
			return rep, fmt.Errorf("%s: %w", g.label, err)
		}
		rep.Functions = append(rep.Functions, snap)
	}
	return rep, nil
}

func (c *Collector) collectGroup(ctx context.Context, group, label, stage string, start, end time.Time) (FunctionSnapshot, error) {
	reportMsgs, err := c.queryMessages(ctx, group, reportQuery, start, end)
	if err != nil {
		return FunctionSnapshot{}, err
	}
	emfMsgs, err := c.queryMessages(ctx, group, emfQuery, start, end)
	if err != nil {
		return FunctionSnapshot{}, err
	}
	return Aggregate(group, label, stage, reportMsgs, emfMsgs), nil
}

func (c *Collector) queryMessages(ctx context.Context, group, query string, start, end time.Time) ([]string, error) {
	out, err := c.api.StartQuery(ctx, &cloudwatchlogs.StartQueryInput{
		LogGroupNames: []string{group},
		StartTime:     new(start.Unix()),
		EndTime:       new(end.Unix()),
		QueryString:   new(query),
	})
	if err != nil {
		return nil, err
	}
	if out.QueryId == nil || *out.QueryId == "" {
		return nil, fmt.Errorf("%w: empty query id", errQueryFailed)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := c.api.GetQueryResults(ctx, &cloudwatchlogs.GetQueryResultsInput{QueryId: out.QueryId})
		if err != nil {
			return nil, err
		}
		switch res.Status {
		case types.QueryStatusComplete:
			return messagesFromResults(res.Results), nil
		case types.QueryStatusFailed, types.QueryStatusCancelled, types.QueryStatusTimeout:
			return nil, fmt.Errorf("%w: status=%s", errQueryFailed, res.Status)
		default:
			t := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		}
	}
}

func messagesFromResults(rows [][]types.ResultField) []string {
	var out []string
	for _, row := range rows {
		var msg, dur, billed, maxMem, init, memSize string
		for _, f := range row {
			if f.Field == nil || f.Value == nil {
				continue
			}
			switch *f.Field {
			case "@message":
				msg = *f.Value
			case "@duration":
				dur = *f.Value
			case "@billedDuration":
				billed = *f.Value
			case "@maxMemoryUsed":
				maxMem = *f.Value
			case "@initDuration":
				init = *f.Value
			case "@memorySize":
				memSize = *f.Value
			}
		}
		if msg != "" {
			out = append(out, msg)
			continue
		}
		if dur == "" && billed == "" {
			continue
		}
		var b strings.Builder
		b.WriteString("REPORT")
		if dur != "" {
			fmt.Fprintf(&b, " Duration: %s ms", dur)
		}
		if billed != "" {
			fmt.Fprintf(&b, " Billed Duration: %s ms", billed)
		}
		if memSize != "" {
			fmt.Fprintf(&b, " Memory Size: %s MB", memSize)
		}
		if maxMem != "" {
			fmt.Fprintf(&b, " Max Memory Used: %s MB", maxMem)
		}
		if init != "" {
			fmt.Fprintf(&b, " Init Duration: %s ms", init)
		}
		out = append(out, b.String())
	}
	return out
}

// Aggregate folds REPORT and EMF lines into one snapshot.
func Aggregate(group, label, stage string, reportLines, emfLines []string) FunctionSnapshot {
	snap := FunctionSnapshot{
		LogGroup:       group,
		Label:          label,
		Stage:          stage,
		Source:         "cloudwatch_logs_insights",
		EMFByOperation: map[string]stats.Summary{},
	}
	var dur, billed, init, maxMem []float64
	emfByOp := map[string][]float64{}
	var crypto, dynamo []float64
	for _, line := range reportLines {
		rl, ok := ParseReportLine(line)
		if !ok {
			continue
		}
		if rl.Timeout {
			snap.Timeouts++
		}
		if rl.DurationMS == 0 && rl.BilledDurationMS == 0 {
			continue
		}
		snap.Invocations++
		if rl.DurationMS > 0 {
			dur = append(dur, rl.DurationMS)
		}
		if rl.BilledDurationMS > 0 {
			billed = append(billed, rl.BilledDurationMS)
		}
		if rl.MaxMemoryUsedMB > 0 {
			maxMem = append(maxMem, rl.MaxMemoryUsedMB)
		}
		if rl.MemorySizeMB > 0 {
			snap.MemorySizeMB = rl.MemorySizeMB
		}
		if rl.HasInit {
			snap.ColdStarts++
			init = append(init, rl.InitDurationMS)
		}
	}
	for _, line := range emfLines {
		m, ok := ParseEMFLine(line)
		if !ok {
			continue
		}
		us := float64(m.DurationUs)
		emfByOp[m.Operation] = append(emfByOp[m.Operation], us)
		switch m.Kind {
		case "crypto":
			crypto = append(crypto, us)
		case "dynamodb":
			dynamo = append(dynamo, us)
		}
	}
	snap.DurationMS = stats.Summarize(dur)
	snap.BilledDurationMS = stats.Summarize(billed)
	snap.InitDurationMS = stats.Summarize(init)
	snap.MaxMemoryUsedMB = stats.Summarize(maxMem)
	snap.EMFCryptoUS = stats.Summarize(crypto)
	snap.EMFDynamoDBUS = stats.Summarize(dynamo)
	for op, samples := range emfByOp {
		snap.EMFByOperation[op] = stats.Summarize(samples)
	}
	return snap
}
