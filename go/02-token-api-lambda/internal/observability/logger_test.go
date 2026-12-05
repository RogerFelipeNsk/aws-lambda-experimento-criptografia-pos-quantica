package observability_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"token-api-lambda/internal/observability"
)

func TestEmitContainsOnlySafeMetadata(t *testing.T) {
	t.Parallel()
	var logs, emf bytes.Buffer
	log := observability.New(&logs, &emf, 1024)
	rec := observability.Record{
		Algorithm:      "ed25519",
		Operation:      observability.OpSign,
		DurationUs:     25,
		PayloadBytes:   80,
		SignatureBytes: 64,
		TokenBytes:     200,
		Result:         "ok",
	}
	log.Emit(t.Context(), rec)

	secret := "ed25519.AAAA.BBBB"
	if bytes.Contains(logs.Bytes(), []byte(secret)) || bytes.Contains(emf.Bytes(), []byte(secret)) {
		t.Fatal("logs must not contain token material")
	}
	for _, banned := range []string{`"token"`, "private_key", "seed", "pad"} {
		if bytes.Contains(logs.Bytes(), []byte(banned)) {
			t.Fatalf("slog contains banned field %s: %s", banned, logs.String())
		}
		if bytes.Contains(emf.Bytes(), []byte(banned)) && banned != `"token"` {
			t.Fatalf("emf contains banned field %s: %s", banned, emf.String())
		}
	}

	var slogLine map[string]any
	if err := json.Unmarshal(logs.Bytes(), &slogLine); err != nil {
		t.Fatalf("slog json: %v (%s)", err, logs.String())
	}
	for _, key := range []string{"algorithm", "operation", "duration_us", "duration_ms", "payload_bytes", "signature_bytes", "token_bytes", "result", "memory_mb"} {
		if _, ok := slogLine[key]; !ok {
			t.Fatalf("missing slog field %s in %v", key, slogLine)
		}
	}
	if slogLine["algorithm"] != "ed25519" || slogLine["result"] != "ok" {
		t.Fatalf("slog values: %+v", slogLine)
	}

	var emfLine map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(emf.Bytes()), &emfLine); err != nil {
		t.Fatalf("emf json: %v (%s)", err, emf.String())
	}
	aws, ok := emfLine["_aws"].(map[string]any)
	if !ok {
		t.Fatalf("missing _aws in %v", emfLine)
	}
	if _, ok := aws["CloudWatchMetrics"]; !ok {
		t.Fatal("missing CloudWatchMetrics")
	}
	if emfLine["algorithm"] != "ed25519" || emfLine["operation"] != "sign" {
		t.Fatalf("emf dimensions: %+v", emfLine)
	}
	if emfLine["memory_mb"] != "1024" {
		t.Fatalf("memory_mb dimension should be string, got %v", emfLine["memory_mb"])
	}
	if !strings.Contains(emf.String(), `"Namespace":"PQC/TokenAPI"`) {
		t.Fatalf("unexpected namespace: %s", emf.String())
	}
}
