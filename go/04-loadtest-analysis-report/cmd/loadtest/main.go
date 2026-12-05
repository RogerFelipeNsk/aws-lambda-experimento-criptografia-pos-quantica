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

	"loadtest-analysis-report/internal/config"
	"loadtest-analysis-report/internal/runner"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log)

	cfgPath := flag.String("config", "configs/scenarios.example.json", "scenario JSON (use configs/scenarios.local.json for real URLs; gitignored)")
	outPath := flag.String("out", "", "write client_http JSON (default: results/raw/loadtest-<utc>.json)")
	dryRun := flag.Bool("dry-run", false, "print planned scenarios and exit without HTTP")
	timeout := flag.Duration("timeout", 30*time.Minute, "wall-clock timeout for the whole run")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("load_config", "err", err)
		os.Exit(2)
	}
	if !cfg.Stage02.Enabled && !cfg.Stage03.Enabled {
		log.Info("nothing_enabled", "hint", "copy scenarios.example.json to scenarios.local.json, fill Function URLs / API endpoint from tofu output, set enabled=true, do not commit")
		os.Exit(0)
	}

	scenarios, err := runner.Plan(cfg)
	if err != nil {
		log.Error("plan", "err", err)
		os.Exit(2)
	}
	log.Info("plan", "scenarios", len(scenarios))
	if *dryRun {
		for _, sc := range scenarios {
			log.Info("scenario", "name", sc.Name, "path", sc.URL, "n", sc.Requests, "c", sc.Concurrency)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeoutCause(ctx, *timeout, errors.New("loadtest wall clock timeout"))
	defer cancel()

	rep, err := runner.New(cfg, nil).Run(ctx)
	if err != nil {
		log.Error("run", "err", err)
		os.Exit(1)
	}

	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		log.Error("marshal", "err", err)
		os.Exit(1)
	}
	out := *outPath
	if out == "" {
		out = filepath.Join("results", "raw", "loadtest-"+time.Now().UTC().Format("20060102T150405Z")+".json")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		log.Error("mkdir", "err", err)
		os.Exit(1)
	}
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		log.Error("write", "err", err)
		os.Exit(1)
	}
	log.Info("wrote_client_http", "path", out, "results", len(rep.Results))
	fmt.Fprintf(os.Stderr, "client HTTP report: %s\n", out)
}
