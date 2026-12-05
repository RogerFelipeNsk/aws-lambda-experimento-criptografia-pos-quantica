package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"loadtest-analysis-report/internal/cloudwatch"
	"loadtest-analysis-report/internal/config"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)

	cfgPath := flag.String("config", "configs/scenarios.example.json", "scenario JSON with log group names")
	profile := flag.String("profile", "", "optional AWS shared config profile (overrides AWS_PROFILE for this process only; never hardcoded)")
	region := flag.String("region", "", "AWS region (default: config file or us-east-1)")
	start := flag.String("start", "-2h", "RFC3339 timestamp or negative duration relative to now")
	end := flag.String("end", "now", "RFC3339 timestamp or 'now'")
	outPath := flag.String("out", "", "write lambda_cloudwatch JSON (default: results/raw/cloudwatch-<utc>.json)")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("load_config", "err", err)
		os.Exit(2)
	}
	if !cfg.Stage02.Enabled && !cfg.Stage03.Enabled {
		log.Info("nothing_enabled", "hint", "enable stages in scenarios.local.json after deploy")
		os.Exit(0)
	}

	reg := *region
	if reg == "" {
		reg = cfg.Region
	}

	endT, err := parseTime(*end, time.Now().UTC())
	if err != nil {
		log.Error("end", "err", err)
		os.Exit(2)
	}
	startT, err := parseStart(*start, endT)
	if err != nil {
		log.Error("start", "err", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	awsCfg, err := cloudwatch.LoadAWSConfig(ctx, reg, *profile)
	if err != nil {
		log.Error("aws_config", "err", err, "hint", "export AWS_PROFILE or pass -profile; do not commit profile names")
		os.Exit(1)
	}

	col := cloudwatch.NewFromConfig(awsCfg, cloudwatch.Options{
		Region:  reg,
		Profile: *profile,
		Start:   startT,
		End:     endT,
		Timeout: 3 * time.Minute,
	})
	rep, err := col.Collect(ctx, cfg)
	if err != nil {
		log.Error("collect", "err", err)
		os.Exit(1)
	}

	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		log.Error("marshal", "err", err)
		os.Exit(1)
	}
	out := *outPath
	if out == "" {
		out = filepath.Join("results", "raw", "cloudwatch-"+time.Now().UTC().Format("20060102T150405Z")+".json")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		log.Error("mkdir", "err", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		log.Error("write", "err", err)
		os.Exit(1)
	}
	log.Info("wrote_lambda_cloudwatch", "path", out, "functions", len(rep.Functions))
	fmt.Fprintf(os.Stderr, "cloudwatch report: %s\n", out)
}

func parseTime(s string, now time.Time) (time.Time, error) {
	switch s {
	case "", "now":
		return now, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return time.Time{}, err
	}
	return now.Add(d), nil
}

func parseStart(s string, end time.Time) (time.Time, error) {
	if s == "" {
		return end.Add(-2 * time.Hour), nil
	}
	t, err := parseTime(s, end)
	if err != nil {
		return time.Time{}, err
	}
	if !t.Before(end) {
		return time.Time{}, errors.New("start must be before end")
	}
	return t, nil
}
