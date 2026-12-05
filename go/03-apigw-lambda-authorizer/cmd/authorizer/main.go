// Command authorizer is the HTTP API v2 REQUEST Lambda Authorizer (simple response).
// EXPECTED_ALGORITHM is fixed per deployed function (ed25519 or mldsa65).
package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"

	"apigw-authorizer/internal/authz"
	"apigw-authorizer/internal/config"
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
	if cfg.KeySource != config.KeySourceSSM {
		slog.Error("startup_config", "error", "authorizer requires KEY_SOURCE=ssm (public key only)")
		return 1
	}

	ctx := context.Background()
	store, err := config.NewSSMStore(ctx, cfg.AWSRegion)
	if err != nil {
		slog.Error("startup_ssm", "error", err.Error())
		return 1
	}
	keys, err := config.LoadAuthorizerVerifier(ctx, cfg, store)
	if err != nil {
		slog.Error("startup_keys", "error", err.Error())
		return 1
	}

	slog.Info("startup",
		"role", "authorizer",
		"expected_algorithm", keys.Algorithm,
		"init_key_source_us", keys.InitUs,
		"pubkey_bytes", keys.Verifier.PublicKeySize(),
		"memory_mb", cfg.MemoryMB,
	)

	a := authz.New(authz.Options{
		Verifier: keys.Verifier,
		Log:      observability.New(os.Stdout, os.Stdout, cfg.MemoryMB),
	})
	lambda.Start(a.Handle)
	return 0
}
