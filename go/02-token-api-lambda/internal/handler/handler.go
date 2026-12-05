// Package handler exposes the experimental token HTTP API.
// Routes fix the algorithm; clients cannot select an implementation via payload.
package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"time"

	pqcrypto "token-api-lambda/internal/crypto"
	"token-api-lambda/internal/observability"
	"token-api-lambda/internal/token"
)

const maxBodyBytes = 256 << 10

// Options configures the HTTP API. Signers must already be loaded at startup.
type Options struct {
	Ed25519 pqcrypto.Signer
	MLDSA65 pqcrypto.Signer
	Log     *observability.Logger
	Now     func() time.Time
	InitUs  int64
}

// API is the HTTP surface used both by the local server and the Lambda adapter.
type API struct {
	ed25519 pqcrypto.Signer
	mldsa   pqcrypto.Signer
	log     *observability.Logger
	now     func() time.Time
	initUs  int64
	mux     *http.ServeMux
}

type signResponse struct {
	Token          string `json:"token"`
	Algorithm      string `json:"algorithm"`
	PayloadBytes   int    `json:"payload_bytes"`
	SignatureBytes int    `json:"signature_bytes"`
	TokenBytes     int    `json:"token_bytes"`
	DurationUs     int64  `json:"duration_us"`
}

type verifySuccess struct {
	Valid          bool          `json:"valid"`
	Algorithm      string        `json:"algorithm"`
	PayloadBytes   int           `json:"payload_bytes"`
	SignatureBytes int           `json:"signature_bytes"`
	DurationUs     int64         `json:"duration_us"`
	Claims         token.Payload `json:"claims"`
}

type errorBody struct {
	Valid bool   `json:"valid"`
	Error string `json:"error"`
}

type verifyRequest struct {
	Token string `json:"token"`
}

type healthBody struct {
	Status          string   `json:"status"`
	GoVersion       string   `json:"go_version"`
	Arch            string   `json:"arch"`
	AlgorithmsReady []string `json:"algorithms_ready"`
	ColdStartInitUs int64    `json:"cold_start_init_us"`
}

// New wires method-aware routes on http.ServeMux. Panics if a signer is missing
// because a process without keys must not serve traffic.
func New(opts Options) *API {
	if opts.Ed25519 == nil || opts.MLDSA65 == nil {
		panic("handler: Ed25519 and ML-DSA-65 signers are required at startup")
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
	mux.HandleFunc("POST /token/ed25519/sign", a.signEd25519)
	mux.HandleFunc("POST /token/ed25519/verify", a.verifyEd25519)
	mux.HandleFunc("POST /token/mldsa/sign", a.signMLDSA)
	mux.HandleFunc("POST /token/mldsa/verify", a.verifyMLDSA)
	mux.HandleFunc("GET /health", a.health)
	a.mux = mux
	return a
}

// Handler returns the method-aware mux for local HTTP and Lambda Function URL.
func (a *API) Handler() http.Handler {
	return a.mux
}

func (a *API) signEd25519(w http.ResponseWriter, r *http.Request) {
	a.sign(w, r, a.ed25519)
}

func (a *API) signMLDSA(w http.ResponseWriter, r *http.Request) {
	a.sign(w, r, a.mldsa)
}

func (a *API) verifyEd25519(w http.ResponseWriter, r *http.Request) {
	a.verify(w, r, a.ed25519.Verifier())
}

func (a *API) verifyMLDSA(w http.ResponseWriter, r *http.Request) {
	a.verify(w, r, a.mldsa.Verifier())
}

func (a *API) sign(w http.ResponseWriter, r *http.Request, signer pqcrypto.Signer) {
	var payload token.Payload
	if err := decodeJSON(w, r, &payload); err != nil {
		a.writeError(w, r, signer.Algorithm(), observability.OpSign, "bad_request", http.StatusBadRequest, 0, 0, 0, 0)
		return
	}

	start := time.Now()
	compact, err := token.Sign(signer, payload)
	durationUs := time.Since(start).Microseconds()
	if err != nil {
		a.writeError(w, r, signer.Algorithm(), observability.OpSign, "internal_error", http.StatusInternalServerError, durationUs, 0, 0, 0)
		return
	}

	parts, err := token.Decode(compact)
	if err != nil {
		a.writeError(w, r, signer.Algorithm(), observability.OpSign, "internal_error", http.StatusInternalServerError, durationUs, 0, 0, 0)
		return
	}

	rec := observability.Record{
		Algorithm:      signer.Algorithm(),
		Operation:      observability.OpSign,
		DurationUs:     durationUs,
		PayloadBytes:   len(parts.PayloadJSON),
		SignatureBytes: len(parts.Signature),
		TokenBytes:     len(compact),
		Result:         "ok",
	}
	a.log.Emit(r.Context(), rec)
	writeJSON(w, http.StatusOK, signResponse{
		Token:          compact,
		Algorithm:      signer.Algorithm(),
		PayloadBytes:   rec.PayloadBytes,
		SignatureBytes: rec.SignatureBytes,
		TokenBytes:     rec.TokenBytes,
		DurationUs:     durationUs,
	})
}

func (a *API) verify(w http.ResponseWriter, r *http.Request, verifier pqcrypto.Verifier) {
	var req verifyRequest
	if err := decodeJSON(w, r, &req); err != nil || req.Token == "" {
		a.writeError(w, r, verifier.Algorithm(), observability.OpVerify, "bad_request", http.StatusBadRequest, 0, 0, 0, 0)
		return
	}

	parts, _ := token.Decode(req.Token)
	payloadBytes := len(parts.PayloadJSON)
	signatureBytes := len(parts.Signature)
	tokenBytes := len(req.Token)

	start := time.Now()
	claims, err := token.Verify(verifier, req.Token, a.now)
	durationUs := time.Since(start).Microseconds()
	if err != nil {
		code, status := classifyVerifyError(err)
		a.writeError(w, r, verifier.Algorithm(), observability.OpVerify, code, status, durationUs, payloadBytes, signatureBytes, tokenBytes)
		return
	}

	rec := observability.Record{
		Algorithm:      verifier.Algorithm(),
		Operation:      observability.OpVerify,
		DurationUs:     durationUs,
		PayloadBytes:   payloadBytes,
		SignatureBytes: signatureBytes,
		TokenBytes:     tokenBytes,
		Result:         "ok",
	}
	a.log.Emit(r.Context(), rec)
	writeJSON(w, http.StatusOK, verifySuccess{
		Valid:          true,
		Algorithm:      verifier.Algorithm(),
		PayloadBytes:   payloadBytes,
		SignatureBytes: signatureBytes,
		DurationUs:     durationUs,
		Claims:         claims,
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

func (a *API) writeError(w http.ResponseWriter, r *http.Request, algorithm, operation, code string, status int, durationUs int64, payloadBytes, signatureBytes, tokenBytes int) {
	a.log.Emit(r.Context(), observability.Record{
		Algorithm:      algorithm,
		Operation:      operation,
		DurationUs:     durationUs,
		PayloadBytes:   payloadBytes,
		SignatureBytes: signatureBytes,
		TokenBytes:     tokenBytes,
		Result:         code,
	})
	writeJSON(w, status, errorBody{Valid: false, Error: code})
}

func classifyVerifyError(err error) (string, int) {
	switch {
	case errors.Is(err, token.ErrInvalidFormat), errors.Is(err, token.ErrInvalidPayload):
		return "invalid_format", http.StatusUnauthorized
	case errors.Is(err, token.ErrAlgorithmMismatch):
		return "algorithm_mismatch", http.StatusUnauthorized
	case errors.Is(err, token.ErrExpired):
		return "token_expired", http.StatusUnauthorized
	case errors.Is(err, token.ErrInvalidSignature):
		return "invalid_signature", http.StatusUnauthorized
	default:
		return "internal_error", http.StatusInternalServerError
	}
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
