package records_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/lambdahttp"
	"apigw-authorizer/internal/records"
	"apigw-authorizer/internal/store"
)

func TestCreateAndGetBoundToSub(t *testing.T) {
	t.Parallel()
	h := records.New(records.Options{
		Store: store.NewMemory(),
		Now:   func() time.Time { return time.Unix(1796472000, 0) },
	}).Handler()

	ctx := lambdahttp.WithIdentity(t.Context(), lambdahttp.Identity{
		Sub:  "user-123",
		Role: "admin",
		Alg:  pqcrypto.AlgEd25519,
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ed25519/records", bytes.NewReader([]byte(`{"body":"ok"}`)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status %d body %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID  string `json:"id"`
		Sub string `json:"sub"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Sub != "user-123" || created.Alg != pqcrypto.AlgEd25519 || created.ID == "" {
		t.Fatalf("%+v", created)
	}

	get := httptest.NewRequestWithContext(ctx, http.MethodGet, "/ed25519/records/"+created.ID, nil)
	got := httptest.NewRecorder()
	h.ServeHTTP(got, get)
	if got.Code != http.StatusOK {
		t.Fatalf("get status %d body %s", got.Code, got.Body.String())
	}

	other := lambdahttp.WithIdentity(t.Context(), lambdahttp.Identity{
		Sub: "other-user", Role: "admin", Alg: pqcrypto.AlgEd25519,
	})
	denied := httptest.NewRequestWithContext(other, http.MethodGet, "/ed25519/records/"+created.ID, nil)
	denyRec := httptest.NewRecorder()
	h.ServeHTTP(denyRec, denied)
	if denyRec.Code != http.StatusNotFound {
		t.Fatalf("cross-sub get status %d, want 404", denyRec.Code)
	}
}

func TestRecordsRejectAlgorithmMismatch(t *testing.T) {
	t.Parallel()
	h := records.New(records.Options{Store: store.NewMemory()}).Handler()
	ctx := lambdahttp.WithIdentity(t.Context(), lambdahttp.Identity{
		Sub: "user-123", Role: "admin", Alg: pqcrypto.AlgEd25519,
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mldsa/records", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d want 403 body %s", rec.Code, rec.Body.String())
	}
}

func TestRecordsUnauthorizedWithoutIdentity(t *testing.T) {
	t.Parallel()
	h := records.New(records.Options{Store: store.NewMemory()}).Handler()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/ed25519/records", bytes.NewReader([]byte(`{}`)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d want 401", rec.Code)
	}
}
