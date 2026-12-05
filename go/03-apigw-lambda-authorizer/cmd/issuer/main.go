// Command issuer emits experimental compact tokens (Ed25519 and ML-DSA-65).
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/aws/aws-lambda-go/lambda"

	"apigw-authorizer/internal/config"
	"apigw-authorizer/internal/httpserver"
	"apigw-authorizer/internal/issuer"
	"apigw-authorizer/internal/lambdahttp"
	"apigw-authorizer/internal/observability"
)

func main() { os.Exit(run()) }

func run() int {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	cfg, err := config.Load()
	if err != nil {
		slog.Error("startup_config", "error", err.Error())
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var store config.ParameterStore
	if cfg.KeySource == config.KeySourceSSM {
		store, err = config.NewSSMStore(ctx, cfg.AWSRegion)
		if err != nil {
			slog.Error("startup_ssm", "error", err.Error())
			return 1
		}
	}

	keys, err := config.LoadIssuerKeys(ctx, cfg, store)
	if err != nil {
		slog.Error("startup_keys", "error", err.Error())
		return 1
	}

	slog.Info("startup",
		"role", "issuer",
		"key_source", keys.Source,
		"init_key_source_us", keys.InitUs,
		"ed25519_pubkey_bytes", keys.Ed25519.PublicKeySize(),
		"mldsa65_pubkey_bytes", keys.MLDSA65.PublicKeySize(),
		"memory_mb", cfg.MemoryMB,
	)

	api := issuer.New(issuer.Options{
		Ed25519: keys.Ed25519,
		MLDSA65: keys.MLDSA65,
		Log:     observability.New(os.Stdout, os.Stdout, cfg.MemoryMB),
		InitUs:  keys.InitUs,
	})

	if os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" {
		lambda.Start(lambdahttp.Handler(api.Handler()))
		return 0
	}
	if err := httpserver.ListenAndServe(ctx, cfg.Port, api.Handler()); err != nil && !errors.Is(err, httpserver.ErrShutdown) {
		slog.Error("http_server", "error", err.Error())
		return 1
	}
	return 0
}
