package issuer_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/issuer"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/token"
)

func newIssuer(t *testing.T) (http.Handler, pqcrypto.Signer, pqcrypto.Signer) {
	t.Helper()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	h := issuer.New(issuer.Options{
		Ed25519: ed,
		MLDSA65: ml,
		Now:     func() time.Time { return time.Unix(1796472000, 0) },
	}).Handler()
	return h, ed, ml
}

func TestIssueAndVerify(t *testing.T) {
	t.Parallel()
	h, ed, ml := newIssuer(t)
	now := func() time.Time { return time.Unix(1796472000, 0) }
	cases := []struct {
		path string
		alg  string
		ver  pqcrypto.Verifier
	}{
		{"/auth/ed25519/token", pqcrypto.AlgEd25519, ed.Verifier()},
		{"/auth/mldsa/token", pqcrypto.AlgMLDSA65, ml.Verifier()},
	}
	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			t.Parallel()
			raw, err := json.Marshal(token.DefaultPayload())
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.path, bytes.NewReader(raw))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
			}
			var got struct {
				Token     string `json:"token"`
				Algorithm string `json:"algorithm"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Algorithm != tc.alg || got.Token == "" {
				t.Fatalf("%+v", got)
			}
			if _, err := token.Verify(tc.ver, got.Token, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIssueDoesNotLogToken(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	var logs, emf bytes.Buffer
	h := issuer.New(issuer.Options{
		Ed25519: ed,
		MLDSA65: ml,
		Log:     observability.New(&logs, &emf, 1024),
	}).Handler()
	raw, _ := json.Marshal(token.DefaultPayload())
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/ed25519/token", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var got struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	combined := logs.String() + emf.String()
	if strings.Contains(combined, got.Token) {
		t.Fatal("logs contained the compact token")
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	h, _, _ := newIssuer(t)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	_ = io.Discard
}
