// Command api serves the experimental token API locally or as an AWS Lambda
// Function URL handler (provided.al2023 / ARM64).
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aws/aws-lambda-go/lambda"

	"token-api-lambda/internal/config"
	"token-api-lambda/internal/handler"
	"token-api-lambda/internal/observability"
)

var errHTTPShutdown = errors.New("http server shutdown")

func main() {
	os.Exit(run())
}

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

	keys, err := config.LoadKeys(ctx, cfg, store)
	if err != nil {
		slog.Error("startup_keys", "error", err.Error())
		return 1
	}

	slog.Info("startup",
		"key_source", string(keys.Source),
		"init_key_source_us", keys.InitUs,
		"ed25519_pubkey_bytes", keys.Ed25519.PublicKeySize(),
		"ed25519_sig_bytes", keys.Ed25519.SignatureSize(),
		"mldsa65_pubkey_bytes", keys.MLDSA65.PublicKeySize(),
		"mldsa65_sig_bytes", keys.MLDSA65.SignatureSize(),
		"memory_mb", cfg.MemoryMB,
	)

	api := handler.New(handler.Options{
		Ed25519: keys.Ed25519,
		MLDSA65: keys.MLDSA65,
		Log:     observability.New(os.Stdout, os.Stdout, cfg.MemoryMB),
		InitUs:  keys.InitUs,
	})

	if os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" {
		lambda.Start(functionURLHandler(api.Handler()))
		return 0
	}

	if err := serveLocal(ctx, cfg.Port, api.Handler()); err != nil && !errors.Is(err, errHTTPShutdown) {
		slog.Error("http_server", "error", err.Error())
		return 1
	}
	return 0
}

func serveLocal(ctx context.Context, port string, h http.Handler) error {
	addr := net.JoinHostPort("", port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	slog.Info("http_listen", "addr", addr)

	shutdownErr := make(chan error, 1)
	context.AfterFunc(ctx, func() {
		shutCtx, cancel := context.WithTimeoutCause(context.Background(), 10*time.Second, errHTTPShutdown)
		defer cancel()
		shutdownErr <- srv.Shutdown(shutCtx)
	})

	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		if shutErr := <-shutdownErr; shutErr != nil {
			return shutErr
		}
		return errHTTPShutdown
	}
	return err
}
