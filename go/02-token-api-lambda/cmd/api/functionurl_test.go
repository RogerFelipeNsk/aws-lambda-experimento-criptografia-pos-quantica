package main

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"

	pqcrypto "token-api-lambda/internal/crypto"
	"token-api-lambda/internal/handler"
	"token-api-lambda/internal/token"
)

func TestFunctionURLHealthAndSign(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	h := handler.New(handler.Options{
		Ed25519: ed,
		MLDSA65: ml,
		Now:     func() time.Time { return time.Unix(1796472000, 0) },
		InitUs:  9,
	}).Handler()
	fn := functionURLHandler(h)

	health, err := fn(t.Context(), events.LambdaFunctionURLRequest{
		RawPath: "/health",
		RequestContext: events.LambdaFunctionURLRequestContext{
			HTTP: events.LambdaFunctionURLRequestContextHTTPDescription{Method: http.MethodGet},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if health.StatusCode != http.StatusOK {
		t.Fatalf("health status %d body %s", health.StatusCode, health.Body)
	}

	payload, err := json.Marshal(token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := fn(t.Context(), events.LambdaFunctionURLRequest{
		RawPath: "/token/ed25519/sign",
		Headers: map[string]string{"content-type": "application/json"},
		Body:    string(payload),
		RequestContext: events.LambdaFunctionURLRequestContext{
			HTTP: events.LambdaFunctionURLRequestContextHTTPDescription{Method: http.MethodPost},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if signed.StatusCode != http.StatusOK {
		t.Fatalf("sign status %d body %s", signed.StatusCode, signed.Body)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(signed.Body), &body); err != nil {
		t.Fatal(err)
	}
	if body["algorithm"] != pqcrypto.AlgEd25519 {
		t.Fatalf("algorithm: %v", body["algorithm"])
	}
	if _, ok := body["token"].(string); !ok {
		t.Fatalf("missing token in %v", body)
	}
}
