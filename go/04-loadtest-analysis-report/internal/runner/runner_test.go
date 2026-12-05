package runner

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"loadtest-analysis-report/internal/config"
	"loadtest-analysis-report/internal/payload"
)

func TestPlanRespectsCap(t *testing.T) {
	t.Parallel()
	cfg := config.Config{
		ConcurrencyLevels:   []int{1, 5},
		PayloadBytes:        []int{256},
		RequestsPerScenario: 10,
		ColdStartRequests:   2,
		MaxTotalRequests:    5,
		Stage02: config.Stage02{
			Enabled: true,
			Targets: []config.Stage02Target{{MemoryMB: 512, BaseURL: "http://127.0.0.1:8080"}},
		},
	}
	if _, err := Plan(cfg); err == nil {
		t.Fatal("expected cap error")
	}
}

func TestStage02SignVerify(t *testing.T) {
	t.Parallel()
	var signs, verifies atomic.Int64
	mux := http.NewServeMux()
	sign := func(alg string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			signs.Add(1)
			raw, _ := io.ReadAll(r.Body)
			if len(raw) != payload.Size256B {
				http.Error(w, "bad size", http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"token": alg + ".aaa.bbb"})
		}
	}
	verify := func(w http.ResponseWriter, _ *http.Request) {
		verifies.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"valid": true})
	}
	mux.HandleFunc("POST /token/ed25519/sign", sign("ed25519"))
	mux.HandleFunc("POST /token/mldsa/sign", sign("mldsa65"))
	mux.HandleFunc("POST /token/ed25519/verify", verify)
	mux.HandleFunc("POST /token/mldsa/verify", verify)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := miniCfg(srv.URL)
	cfg.Stage02 = config.Stage02{
		Enabled: true,
		Targets: []config.Stage02Target{{MemoryMB: 512, BaseURL: srv.URL}},
	}
	rep, err := New(cfg, srv.Client()).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) == 0 {
		t.Fatal("no results")
	}
	if signs.Load() == 0 || verifies.Load() == 0 {
		t.Fatalf("signs=%d verifies=%d", signs.Load(), verifies.Load())
	}
	for _, r := range rep.Results {
		if strings.Contains(mustJSON(r), ".aaa.bbb") {
			t.Fatal("token leaked into client report")
		}
		if r.Stats.Invocations == 0 {
			t.Fatalf("empty stats: %+v", r)
		}
	}
}

func TestStage03Header431(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/ed25519/token", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"token": "ed25519.aaa.bbb"})
	})
	mux.HandleFunc("POST /auth/mldsa/token", func(w http.ResponseWriter, _ *http.Request) {
		// Oversized compact token (not a real signature) to force a large Authorization line.
		writeJSON(w, http.StatusOK, map[string]string{"token": strings.Repeat("A", 9000)})
	})
	mux.HandleFunc("POST /ed25519/records", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, map[string]string{"id": "rec-ed"})
	})
	mux.HandleFunc("GET /ed25519/records/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id")})
	})
	mux.HandleFunc("POST /mldsa/records", func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Authorization")) > 1000 {
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"id": "rec-1"})
	})
	mux.HandleFunc("GET /mldsa/records/{id}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("Authorization")) > 1000 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id")})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := miniCfg(srv.URL)
	cfg.PayloadBytes = []int{payload.Size4KB}
	cfg.Stage03 = config.Stage03{Enabled: true, APIBaseURL: srv.URL, MemoryMB: 1024}
	rep, err := New(cfg, srv.Client()).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var saw431, saw403 bool
	for _, r := range rep.Results {
		if r.Scenario.Operation == OpAuthPOST && r.Stats.Status431 > 0 {
			saw431 = true
		}
		if r.Scenario.Operation == OpAuthGET && r.Stats.Status403 > 0 {
			saw403 = true
		}
	}
	if !saw431 {
		t.Fatal("expected explicit 431 on ML-DSA authenticated POST")
	}
	if !saw403 {
		t.Fatal("expected explicit 403 on ML-DSA authenticated GET")
	}
}

func TestWarmConcurrency(t *testing.T) {
	t.Parallel()
	var n atomic.Int64
	mux := http.NewServeMux()
	sign := func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		time.Sleep(20 * time.Millisecond)
		writeJSON(w, http.StatusOK, map[string]string{"token": "ed25519.aaa.bbb"})
	}
	mux.HandleFunc("POST /token/ed25519/sign", sign)
	mux.HandleFunc("POST /token/mldsa/sign", sign)
	mux.HandleFunc("POST /token/ed25519/verify", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"valid": true})
	})
	mux.HandleFunc("POST /token/mldsa/verify", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"valid": true})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := miniCfg(srv.URL)
	cfg.ConcurrencyLevels = []int{5}
	cfg.RequestsPerScenario = 10
	cfg.WarmupRequests = 0
	cfg.ColdStartRequests = 0
	cfg.PayloadBytes = []int{256}
	cfg.Stage02 = config.Stage02{
		Enabled: true,
		Targets: []config.Stage02Target{{MemoryMB: 512, BaseURL: srv.URL}},
	}
	// Only warm sign: disable verify by using a custom plan via Run — verify will also fire.
	start := time.Now()
	rep, err := New(cfg, srv.Client()).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("concurrency did not overlap: elapsed=%s", elapsed)
	}
	found := false
	for _, r := range rep.Results {
		if r.Scenario.Operation == OpSign && r.Scenario.Kind == KindWarm && r.Scenario.Concurrency == 5 {
			found = true
			if r.Stats.ThroughputRPS <= 0 {
				t.Fatalf("throughput=%v", r.Stats.ThroughputRPS)
			}
		}
	}
	if !found {
		t.Fatal("missing warm sign c=5")
	}
}

func TestSummarizeHTTP(t *testing.T) {
	t.Parallel()
	samples := []Sample{
		{Latency: 10 * time.Millisecond, Status: 200, RequestBytes: 100, ResponseBytes: 50},
		{Latency: 20 * time.Millisecond, Status: 200, RequestBytes: 100, ResponseBytes: 50},
		{Latency: 30 * time.Millisecond, Status: 431, Err: "http_431", RequestBytes: 200, ResponseBytes: 10},
	}
	s := summarizeHTTP(samples, 100*time.Millisecond)
	if s.Invocations != 3 || s.Errors != 1 || s.Status431 != 1 {
		t.Fatalf("%+v", s)
	}
	if s.LatencyMS.P50 != 20 {
		t.Fatalf("p50=%v", s.LatencyMS.P50)
	}
	if s.ThroughputRPS != 30 {
		t.Fatalf("rps=%v", s.ThroughputRPS)
	}
}

func miniCfg(base string) config.Config {
	return config.Config{
		Region:              "us-east-1",
		RequestTimeout:      2 * time.Second,
		ConcurrencyLevels:   []int{1},
		PayloadBytes:        []int{256},
		WarmupRequests:      0,
		RequestsPerScenario: 2,
		ColdStartRequests:   1,
		ColdStartGap:        time.Millisecond,
		MaxTotalRequests:    5000,
		Stage03:             config.Stage03{MemoryMB: 1024, APIBaseURL: base},
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
