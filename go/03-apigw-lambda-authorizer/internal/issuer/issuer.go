// Package issuer exposes POST /auth/{alg}/token. The route fixes the algorithm.
package issuer

import (
	"encoding/json"
	"net/http"
	"runtime"
	"time"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/token"
)

const maxBodyBytes = 256 << 10

// Options configures the issuer HTTP API. Signers must already be loaded at startup.
type Options struct {
	Ed25519 pqcrypto.Signer
	MLDSA65 pqcrypto.Signer
	Log     *observability.Logger
	Now     func() time.Time
	InitUs  int64
}

// API emits compact tokens. It never generates keys.
type API struct {
	ed25519 pqcrypto.Signer
	mldsa   pqcrypto.Signer
	log     *observability.Logger
	now     func() time.Time
	initUs  int64
	mux     *http.ServeMux
}

type issueResponse struct {
	Token          string `json:"token"`
	Algorithm      string `json:"algorithm"`
	PayloadBytes   int    `json:"payload_bytes"`
	SignatureBytes int    `json:"signature_bytes"`
	TokenBytes     int    `json:"token_bytes"`
	DurationUs     int64  `json:"duration_us"`
}

type errorBody struct {
	Error string `json:"error"`
}

type healthBody struct {
	Status          string   `json:"status"`
	GoVersion       string   `json:"go_version"`
	Arch            string   `json:"arch"`
	AlgorithmsReady []string `json:"algorithms_ready"`
	ColdStartInitUs int64    `json:"cold_start_init_us"`
}

// New wires method-aware issuer routes.
func New(opts Options) *API {
	if opts.Ed25519 == nil || opts.MLDSA65 == nil {
		panic("issuer: Ed25519 and ML-DSA-65 signers are required at startup")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = observability.Discard()
	}
	a := &API{
		ed25519: opts.Ed25519,
		mldsa:   opts.MLDSA65,
		log:     opts.Log,
		now:     opts.Now,
		initUs:  opts.InitUs,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/ed25519/token", a.issueEd25519)
	mux.HandleFunc("POST /auth/mldsa/token", a.issueMLDSA)
	mux.HandleFunc("GET /health", a.health)
	a.mux = mux
	return a
}

// Handler returns the mux for local HTTP and API Gateway HTTP API v2.
func (a *API) Handler() http.Handler { return a.mux }

func (a *API) issueEd25519(w http.ResponseWriter, r *http.Request) {
	a.issue(w, r, a.ed25519)
}

func (a *API) issueMLDSA(w http.ResponseWriter, r *http.Request) {
	a.issue(w, r, a.mldsa)
}

func (a *API) issue(w http.ResponseWriter, r *http.Request, signer pqcrypto.Signer) {
	var payload token.Payload
	if err := decodeJSON(w, r, &payload); err != nil {
		a.writeError(w, r, signer.Algorithm(), "bad_request", http.StatusBadRequest, 0, 0, 0, 0)
		return
	}
	start := time.Now()
	compact, err := token.Sign(signer, payload)
	durationUs := time.Since(start).Microseconds()
	if err != nil {
		a.writeError(w, r, signer.Algorithm(), "internal_error", http.StatusInternalServerError, durationUs, 0, 0, 0)
		return
	}
	parts, err := token.Decode(compact)
	if err != nil {
		a.writeError(w, r, signer.Algorithm(), "internal_error", http.StatusInternalServerError, durationUs, 0, 0, 0)
		return
	}
	rec := observability.Record{
		Algorithm:      signer.Algorithm(),
		Operation:      observability.OpIssue,
		DurationUs:     durationUs,
		PayloadBytes:   len(parts.PayloadJSON),
		SignatureBytes: len(parts.Signature),
		TokenBytes:     len(compact),
		Result:         "ok",
	}
	a.log.Emit(r.Context(), rec)
	writeJSON(w, http.StatusOK, issueResponse{
		Token:          compact,
		Algorithm:      signer.Algorithm(),
		PayloadBytes:   rec.PayloadBytes,
		SignatureBytes: rec.SignatureBytes,
		TokenBytes:     rec.TokenBytes,
		DurationUs:     durationUs,
	})
}

func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthBody{
		Status:          "ok",
		GoVersion:       runtime.Version(),
		Arch:            runtime.GOARCH,
		AlgorithmsReady: []string{a.ed25519.Algorithm(), a.mldsa.Algorithm()},
		ColdStartInitUs: a.initUs,
	})
}

func (a *API) writeError(w http.ResponseWriter, r *http.Request, algorithm, code string, status int, durationUs int64, payloadBytes, signatureBytes, tokenBytes int) {
	a.log.Emit(r.Context(), observability.Record{
		Algorithm:      algorithm,
		Operation:      observability.OpIssue,
		DurationUs:     durationUs,
		PayloadBytes:   payloadBytes,
		SignatureBytes: signatureBytes,
		TokenBytes:     tokenBytes,
		Result:         code,
	})
	writeJSON(w, status, errorBody{Error: code})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
