// Command api is the protected records API backed by DynamoDB.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/aws/aws-lambda-go/lambda"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"apigw-authorizer/internal/config"
	"apigw-authorizer/internal/httpserver"
	"apigw-authorizer/internal/lambdahttp"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/records"
	"apigw-authorizer/internal/store"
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

	var repo store.Store
	if os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" {
		if cfg.TableName == "" {
			slog.Error("startup_config", "error", "TABLE_NAME is required")
			return 1
		}
		var opts []func(*awsconfig.LoadOptions) error
		if cfg.AWSRegion != "" {
			opts = append(opts, awsconfig.WithRegion(cfg.AWSRegion))
		}
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			slog.Error("startup_aws", "error", err.Error())
			return 1
		}
		repo = store.NewDynamoDB(dynamodb.NewFromConfig(awsCfg), cfg.TableName)
	} else {
		slog.Info("startup", "store", "memory", "note", "local process uses in-memory store; DynamoDB is used in Lambda")
		repo = store.NewMemory()
	}

	slog.Info("startup", "role", "api", "table_set", cfg.TableName != "", "memory_mb", cfg.MemoryMB)

	api := records.New(records.Options{
		Store: repo,
		Log:   observability.New(os.Stdout, os.Stdout, cfg.MemoryMB),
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
