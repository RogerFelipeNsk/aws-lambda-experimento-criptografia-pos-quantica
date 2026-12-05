package handler_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pqcrypto "token-api-lambda/internal/crypto"
	"token-api-lambda/internal/handler"
	"token-api-lambda/internal/observability"
	"token-api-lambda/internal/token"
)

type signResp struct {
	Token          string `json:"token"`
	Algorithm      string `json:"algorithm"`
	PayloadBytes   int    `json:"payload_bytes"`
	SignatureBytes int    `json:"signature_bytes"`
	TokenBytes     int    `json:"token_bytes"`
	DurationUs     int64  `json:"duration_us"`
}

type verifyResp struct {
	Valid          bool          `json:"valid"`
	Algorithm      string        `json:"algorithm"`
	PayloadBytes   int           `json:"payload_bytes"`
	SignatureBytes int           `json:"signature_bytes"`
	DurationUs     int64         `json:"duration_us"`
	Claims         token.Payload `json:"claims"`
	Error          string        `json:"error"`
}

type healthResp struct {
	Status          string   `json:"status"`
	GoVersion       string   `json:"go_version"`
	Arch            string   `json:"arch"`
	AlgorithmsReady []string `json:"algorithms_ready"`
	ColdStartInitUs int64    `json:"cold_start_init_us"`
}

func newAPI(t *testing.T, logs, emf io.Writer) http.Handler {
	t.Helper()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	var log *observability.Logger
	if logs != nil || emf != nil {
		log = observability.New(discardIfNil(logs), discardIfNil(emf), 512)
	}
	return handler.New(handler.Options{
		Ed25519: ed,
		MLDSA65: ml,
		Log:     log,
		Now:     func() time.Time { return time.Unix(1796472000, 0) },
		InitUs:  1234,
	}).Handler()
}

func discardIfNil(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

func doJSON(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealth(t *testing.T) {
	t.Parallel()
	rec := doJSON(t, newAPI(t, nil, nil), http.MethodGet, "/health", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var got healthResp
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "ok" || got.GoVersion == "" || got.Arch == "" {
		t.Fatalf("health: %+v", got)
	}
	if got.ColdStartInitUs != 1234 {
		t.Fatalf("cold_start_init_us: %d", got.ColdStartInitUs)
	}
	if len(got.AlgorithmsReady) != 2 {
		t.Fatalf("algorithms_ready: %v", got.AlgorithmsReady)
	}
	for _, banned := range []string{"private", "seed", "BEGIN", "token"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), banned) && banned != "token" {
			t.Fatalf("health leaked %q: %s", banned, rec.Body.String())
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	routes := []struct {
		sign   string
		verify string
		alg    string
	}{
		{"/token/ed25519/sign", "/token/ed25519/verify", pqcrypto.AlgEd25519},
		{"/token/mldsa/sign", "/token/mldsa/verify", pqcrypto.AlgMLDSA65},
	}
	for _, rt := range routes {
		t.Run(rt.alg, func(t *testing.T) {
			t.Parallel()
			signRec := doJSON(t, h, http.MethodPost, rt.sign, token.DefaultPayload())
			if signRec.Code != http.StatusOK {
				t.Fatalf("sign status %d body %s", signRec.Code, signRec.Body.String())
			}
			var signed signResp
			if err := json.Unmarshal(signRec.Body.Bytes(), &signed); err != nil {
				t.Fatal(err)
			}
			if signed.Algorithm != rt.alg || signed.Token == "" || signed.TokenBytes != len(signed.Token) {
				t.Fatalf("sign response: %+v", signed)
			}
			if signed.SignatureBytes <= 0 || signed.PayloadBytes <= 0 {
				t.Fatalf("missing sizes: %+v", signed)
			}

			verifyRec := doJSON(t, h, http.MethodPost, rt.verify, map[string]string{"token": signed.Token})
			if verifyRec.Code != http.StatusOK {
				t.Fatalf("verify status %d body %s", verifyRec.Code, verifyRec.Body.String())
			}
			var verified verifyResp
			if err := json.Unmarshal(verifyRec.Body.Bytes(), &verified); err != nil {
				t.Fatal(err)
			}
			if !verified.Valid || verified.Algorithm != rt.alg {
				t.Fatalf("verify: %+v", verified)
			}
			if verified.Claims.Sub != "user-123" || verified.Error != "" {
				t.Fatalf("claims: %+v", verified)
			}
			if strings.Contains(verifyRec.Body.String(), signed.Token) {
				t.Fatal("verify response must not echo the compact token")
			}
		})
	}
}

func TestAlgorithmConfusionOnRoutes(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	edSign := doJSON(t, h, http.MethodPost, "/token/ed25519/sign", token.DefaultPayload())
	mlSign := doJSON(t, h, http.MethodPost, "/token/mldsa/sign", token.DefaultPayload())
	var ed, ml signResp
	if err := json.Unmarshal(edSign.Body.Bytes(), &ed); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mlSign.Body.Bytes(), &ml); err != nil {
		t.Fatal(err)
	}

	cross := doJSON(t, h, http.MethodPost, "/token/mldsa/verify", map[string]string{"token": ed.Token})
	assertError(t, cross, http.StatusUnauthorized, "algorithm_mismatch")
	cross2 := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": ml.Token})
	assertError(t, cross2, http.StatusUnauthorized, "algorithm_mismatch")

	swapped := swapAlg(t, ed.Token, pqcrypto.AlgMLDSA65)
	swappedToML := doJSON(t, h, http.MethodPost, "/token/mldsa/verify", map[string]string{"token": swapped})
	assertError(t, swappedToML, http.StatusUnauthorized, "invalid_signature")
	swappedToED := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": swapped})
	assertError(t, swappedToED, http.StatusUnauthorized, "algorithm_mismatch")
}

func TestTamperedPayloadRejected(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	for _, path := range []struct{ sign, verify string }{
		{"/token/ed25519/sign", "/token/ed25519/verify"},
		{"/token/mldsa/sign", "/token/mldsa/verify"},
	} {
		rec := doJSON(t, h, http.MethodPost, path.sign, token.DefaultPayload())
		var signed signResp
		if err := json.Unmarshal(rec.Body.Bytes(), &signed); err != nil {
			t.Fatal(err)
		}
		parts, err := token.Decode(signed.Token)
		if err != nil {
			t.Fatal(err)
		}
		tamperedJSON := bytes.Clone(parts.PayloadJSON)
		tamperedJSON[0] ^= 0x01
		tampered := parts.Alg + "." + base64.RawURLEncoding.EncodeToString(tamperedJSON) + "." + base64.RawURLEncoding.EncodeToString(parts.Signature)
		got := doJSON(t, h, http.MethodPost, path.verify, map[string]string{"token": tampered})
		assertError(t, got, http.StatusUnauthorized, "invalid_signature")
	}
}

func TestExpiredTokenRejected(t *testing.T) {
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
		Now:     func() time.Time { return time.Unix(token.DefaultPayload().Exp, 0) },
		InitUs:  1,
	}).Handler()

	signRec := doJSON(t, h, http.MethodPost, "/token/ed25519/sign", token.DefaultPayload())
	var signed signResp
	if err := json.Unmarshal(signRec.Body.Bytes(), &signed); err != nil {
		t.Fatal(err)
	}
	got := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": signed.Token})
	assertError(t, got, http.StatusUnauthorized, "token_expired")
}

func TestInvalidFormatRejected(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	got := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": "not-a-token"})
	assertError(t, got, http.StatusUnauthorized, "invalid_format")
}

func TestBadJSONRejected(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token/ed25519/sign", strings.NewReader("{"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertError(t, rec, http.StatusBadRequest, "bad_request")
}

func TestMethodNotAllowed(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	rec := doJSON(t, h, http.MethodGet, "/token/ed25519/sign", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("got %d want 405", rec.Code)
	}
}

func TestKeysAreNotRegeneratedPerRequest(t *testing.T) {
	t.Parallel()
	h := newAPI(t, nil, nil)
	first := doJSON(t, h, http.MethodPost, "/token/ed25519/sign", token.DefaultPayload())
	second := doJSON(t, h, http.MethodPost, "/token/ed25519/sign", token.DefaultPayload())
	var a, b signResp
	if err := json.Unmarshal(first.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(second.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	v1 := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": a.Token})
	v2 := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": b.Token})
	if v1.Code != http.StatusOK || v2.Code != http.StatusOK {
		t.Fatalf("both tokens must verify with the startup key: %d %d", v1.Code, v2.Code)
	}
}

func TestLogsNeverContainTokenOrKeys(t *testing.T) {
	t.Parallel()
	var logs, emf bytes.Buffer
	h := newAPI(t, &logs, &emf)
	payload := token.DefaultPayload()
	payload.Pad = "SECRET_PAD_MUST_NOT_APPEAR_IN_LOGS"
	signRec := doJSON(t, h, http.MethodPost, "/token/mldsa/sign", payload)
	var signed signResp
	if err := json.Unmarshal(signRec.Body.Bytes(), &signed); err != nil {
		t.Fatal(err)
	}
	_ = doJSON(t, h, http.MethodPost, "/token/mldsa/verify", map[string]string{"token": signed.Token})

	combined := logs.String() + emf.String()
	if strings.Contains(combined, signed.Token) {
		t.Fatal("logs contained the compact token")
	}
	if strings.Contains(combined, payload.Pad) {
		t.Fatal("logs contained payload pad")
	}
	if strings.Contains(combined, payload.Sub) || strings.Contains(combined, payload.Name) {
		t.Fatal("logs contained claims")
	}
}

func TestConcurrentHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newAPI(t, nil, nil)
	const goroutines = 24
	var failures atomic.Int64
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			select {
			case <-ctx.Done():
				return
			default:
			}
			signRec := doJSON(t, h, http.MethodPost, "/token/ed25519/sign", token.DefaultPayload())
			if signRec.Code != http.StatusOK {
				failures.Add(1)
				t.Errorf("sign: %d %s", signRec.Code, signRec.Body.String())
				return
			}
			var signed signResp
			if err := json.Unmarshal(signRec.Body.Bytes(), &signed); err != nil {
				failures.Add(1)
				t.Errorf("decode: %v", err)
				return
			}
			verifyRec := doJSON(t, h, http.MethodPost, "/token/ed25519/verify", map[string]string{"token": signed.Token})
			if verifyRec.Code != http.StatusOK {
				failures.Add(1)
				t.Errorf("verify: %d %s", verifyRec.Code, verifyRec.Body.String())
			}
			mlSign := doJSON(t, h, http.MethodPost, "/token/mldsa/sign", token.DefaultPayload())
			if mlSign.Code != http.StatusOK {
				failures.Add(1)
				t.Errorf("mldsa sign: %d", mlSign.Code)
			}
		})
	}
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("concurrent failures: %d", failures.Load())
	}
}

func assertError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d want %d body %s", rec.Code, status, rec.Body.String())
	}
	var got verifyResp
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Valid {
		t.Fatal("valid should be false")
	}
	if got.Error != code {
		t.Fatalf("error %q want %q", got.Error, code)
	}
}

func swapAlg(t *testing.T, compact, newAlg string) string {
	t.Helper()
	alg, rest, ok := strings.Cut(compact, ".")
	if !ok || alg == "" {
		t.Fatalf("cannot swap alg of %q", compact)
	}
	return newAlg + "." + rest
}
