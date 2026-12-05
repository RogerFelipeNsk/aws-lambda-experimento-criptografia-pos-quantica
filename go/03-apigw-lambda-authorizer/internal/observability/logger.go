// Package observability emits structured application logs and CloudWatch EMF.
// Tokens, Authorization headers, payloads and key material must never be written.
package observability

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strconv"
	"time"
)

const emfNamespace = "PQC/APIGW"

const (
	OpIssue     = "issue"
	OpAuthorize = "authorize"
	OpPut       = "put"
	OpGet       = "get"
)

// Record is the safe metadata set emitted for issuer, authorizer and API operations.
type Record struct {
	Algorithm      string
	Operation      string
	DurationUs     int64
	PayloadBytes   int
	SignatureBytes int
	TokenBytes     int
	HeaderBytes    int
	Result         string
}

// Logger writes slog JSON and a sibling EMF document.
type Logger struct {
	log      *slog.Logger
	emf      io.Writer
	memoryMB int
}

// New constructs a logger. memoryMB is AWS_LAMBDA_FUNCTION_MEMORY_SIZE (0 locally).
func New(logs, emf io.Writer, memoryMB int) *Logger {
	if logs == nil {
		logs = io.Discard
	}
	if emf == nil {
		emf = io.Discard
	}
	return &Logger{
		log: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})),
		emf:      emf,
		memoryMB: memoryMB,
	}
}

// Discard returns a logger that writes nowhere.
func Discard() *Logger {
	return New(io.Discard, io.Discard, 0)
}

// Emit writes one slog record and one EMF line with the allowed metric fields only.
func (l *Logger) Emit(ctx context.Context, rec Record) {
	if l == nil {
		return
	}
	durationMs := float64(rec.DurationUs) / 1000.0
	l.log.InfoContext(ctx, "pqc_operation",
		slog.String("algorithm", rec.Algorithm),
		slog.String("operation", rec.Operation),
		slog.Int64("duration_us", rec.DurationUs),
		slog.Float64("duration_ms", durationMs),
		slog.Int("payload_bytes", rec.PayloadBytes),
		slog.Int("signature_bytes", rec.SignatureBytes),
		slog.Int("token_bytes", rec.TokenBytes),
		slog.Int("header_bytes", rec.HeaderBytes),
		slog.String("result", rec.Result),
		slog.Int("memory_mb", l.memoryMB),
	)
	l.writeEMF(rec, durationMs)
}

type emfAWS struct {
	Timestamp         int64            `json:"Timestamp"`
	CloudWatchMetrics []emfMetricBlock `json:"CloudWatchMetrics"`
}

type emfMetricBlock struct {
	Namespace  string      `json:"Namespace"`
	Dimensions [][]string  `json:"Dimensions"`
	Metrics    []emfMetric `json:"Metrics"`
}

type emfMetric struct {
	Name string `json:"Name"`
	Unit string `json:"Unit"`
}

type emfLine struct {
	AWS            emfAWS  `json:"_aws"`
	Algorithm      string  `json:"algorithm"`
	Operation      string  `json:"operation"`
	Result         string  `json:"result"`
	MemoryMB       string  `json:"memory_mb"`
	DurationUs     int64   `json:"duration_us"`
	DurationMs     float64 `json:"duration_ms"`
	PayloadBytes   int     `json:"payload_bytes"`
	SignatureBytes int     `json:"signature_bytes"`
	TokenBytes     int     `json:"token_bytes"`
	HeaderBytes    int     `json:"header_bytes"`
}

func (l *Logger) writeEMF(rec Record, durationMs float64) {
	doc := emfLine{
		AWS: emfAWS{
			Timestamp: time.Now().UnixMilli(),
			CloudWatchMetrics: []emfMetricBlock{{
				Namespace:  emfNamespace,
				Dimensions: [][]string{{"algorithm", "operation", "result", "memory_mb"}},
				Metrics: []emfMetric{
					{Name: "duration_us", Unit: "Microseconds"},
					{Name: "duration_ms", Unit: "Milliseconds"},
					{Name: "payload_bytes", Unit: "Bytes"},
					{Name: "signature_bytes", Unit: "Bytes"},
					{Name: "token_bytes", Unit: "Bytes"},
					{Name: "header_bytes", Unit: "Bytes"},
				},
			}},
		},
		Algorithm:      rec.Algorithm,
		Operation:      rec.Operation,
		Result:         rec.Result,
		MemoryMB:       strconv.Itoa(l.memoryMB),
		DurationUs:     rec.DurationUs,
		DurationMs:     durationMs,
		PayloadBytes:   rec.PayloadBytes,
		SignatureBytes: rec.SignatureBytes,
		TokenBytes:     rec.TokenBytes,
		HeaderBytes:    rec.HeaderBytes,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_, _ = l.emf.Write(raw)
}
