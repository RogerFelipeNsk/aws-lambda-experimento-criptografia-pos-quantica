package benchmark_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"token-api-lambda/internal/benchmark"
	pqcrypto "token-api-lambda/internal/crypto"
	"token-api-lambda/internal/handler"
)

func newHandler(b *testing.B) http.Handler {
	b.Helper()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		b.Fatal(err)
	}
	return handler.New(handler.Options{
		Ed25519: ed,
		MLDSA65: ml,
		Now:     func() time.Time { return time.Unix(1796472000, 0) },
	}).Handler()
}

func BenchmarkHTTPSign(b *testing.B) {
	h := newHandler(b)
	routes := []struct {
		alg  string
		path string
	}{
		{pqcrypto.AlgEd25519, "/token/ed25519/sign"},
		{pqcrypto.AlgMLDSA65, "/token/mldsa/sign"},
	}
	for _, rt := range routes {
		for _, size := range benchmark.PayloadSizes {
			_, raw := benchmark.MustExactJSON(size)
			b.Run(fmt.Sprintf("%s/%dB", rt.alg, size), func(b *testing.B) {
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					req := httptest.NewRequest(http.MethodPost, rt.path, bytes.NewReader(raw))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						b.Fatalf("status %d body %s", rec.Code, rec.Body.String())
					}
				}
				b.ReportMetric(float64(size), "payload_bytes")
			})
		}
	}
}

func BenchmarkHTTPVerify(b *testing.B) {
	h := newHandler(b)
	routes := []struct {
		alg  string
		sign string
		path string
	}{
		{pqcrypto.AlgEd25519, "/token/ed25519/sign", "/token/ed25519/verify"},
		{pqcrypto.AlgMLDSA65, "/token/mldsa/sign", "/token/mldsa/verify"},
	}
	for _, rt := range routes {
		for _, size := range benchmark.PayloadSizes {
			_, raw := benchmark.MustExactJSON(size)
			signReq := httptest.NewRequest(http.MethodPost, rt.sign, bytes.NewReader(raw))
			signReq.Header.Set("Content-Type", "application/json")
			signRec := httptest.NewRecorder()
			h.ServeHTTP(signRec, signReq)
			if signRec.Code != http.StatusOK {
				b.Fatalf("sign status %d body %s", signRec.Code, signRec.Body.String())
			}
			var signed struct {
				Token      string `json:"token"`
				TokenBytes int    `json:"token_bytes"`
			}
			if err := json.Unmarshal(signRec.Body.Bytes(), &signed); err != nil {
				b.Fatal(err)
			}
			verifyBody, err := json.Marshal(map[string]string{"token": signed.Token})
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s/%dB", rt.alg, size), func(b *testing.B) {
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					req := httptest.NewRequest(http.MethodPost, rt.path, bytes.NewReader(verifyBody))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						b.Fatalf("status %d body %s", rec.Code, rec.Body.String())
					}
				}
				b.ReportMetric(float64(signed.TokenBytes), "token_bytes")
				b.ReportMetric(float64(size), "payload_bytes")
			})
		}
	}
}

func TestExactJSONSizes(t *testing.T) {
	t.Parallel()
	for _, size := range benchmark.PayloadSizes {
		_, raw := benchmark.MustExactJSON(size)
		if len(raw) != size {
			t.Fatalf("size %d: got %d", size, len(raw))
		}
	}
}
