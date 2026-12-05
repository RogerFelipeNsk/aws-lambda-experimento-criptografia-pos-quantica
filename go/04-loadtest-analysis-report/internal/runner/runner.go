// Package runner executes controlled HTTP load against Etapa 02 Function URLs
// and Etapa 03 HTTP API v2. It records only client-side metrics.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"loadtest-analysis-report/internal/config"
	"loadtest-analysis-report/internal/payload"
)

var (
	errRequestTimeout = errors.New("client HTTP request timed out")
	errCapExceeded    = errors.New("planned requests exceed max_total_requests")
)

// Kind classifies a scenario. Cold start is always concurrency=1 with a gap.
const (
	KindColdStart = "cold_start"
	KindWarm      = "warm"
)

// Operation is the HTTP operation under test.
const (
	OpSign     = "sign"
	OpVerify   = "verify"
	OpIssue    = "issue"
	OpAuthPOST = "authenticated_post"
	OpAuthGET  = "authenticated_get"
)

// Scenario is one named batch of identical HTTP calls.
type Scenario struct {
	Name         string        `json:"name"`
	Stage        string        `json:"stage"`
	Kind         string        `json:"kind"`
	Algorithm    string        `json:"algorithm"`
	Operation    string        `json:"operation"`
	MemoryMB     int           `json:"memory_mb"`
	PayloadBytes int           `json:"payload_bytes"`
	Concurrency  int           `json:"concurrency"`
	Requests     int           `json:"requests"`
	Gap          time.Duration `json:"-"`
	URL          string        `json:"url_path"`
	Method       string        `json:"method"`
	baseURL      string
}

// Sample is one client HTTP observation. Tokens are never stored.
type Sample struct {
	Latency       time.Duration
	Status        int
	Err           string
	RequestBytes  int
	ResponseBytes int
}

// Result is the aggregated client metrics for one scenario.
type Result struct {
	Scenario Scenario  `json:"scenario"`
	Stats    HTTPStats `json:"client_http"`
	Notes    string    `json:"notes,omitempty"`
}

// Report is the full client-side artifact written to results/raw/.
type Report struct {
	Kind      string    `json:"kind"`
	Generated time.Time `json:"generated_at"`
	Region    string    `json:"region,omitempty"`
	Results   []Result  `json:"results"`
	Warnings  []string  `json:"warnings,omitempty"`
}

// Runner executes scenarios with a shared HTTP client and per-request timeouts.
type Runner struct {
	cfg    config.Config
	client *http.Client
	now    func() time.Time
}

// New constructs a Runner. client may be nil.
func New(cfg config.Config, client *http.Client) *Runner {
	if client == nil {
		client = &http.Client{
			Timeout: cfg.RequestTimeout + time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 32,
			},
		}
	}
	return &Runner{cfg: cfg, client: client, now: time.Now}
}

// Plan builds the scenario list without executing HTTP.
func Plan(cfg config.Config) ([]Scenario, error) {
	var out []Scenario
	if cfg.Stage02.Enabled {
		out = append(out, planStage02(cfg)...)
	}
	if cfg.Stage03.Enabled {
		out = append(out, planStage03(cfg)...)
	}
	filtered := out[:0]
	for _, s := range out {
		if s.Requests > 0 {
			filtered = append(filtered, s)
		}
	}
	out = filtered
	var total int
	for _, s := range out {
		total += s.Requests
		if s.Kind == KindWarm {
			total += cfg.WarmupRequests
		}
	}
	if total > cfg.MaxTotalRequests {
		return nil, fmt.Errorf("%w: planned %d, cap %d", errCapExceeded, total, cfg.MaxTotalRequests)
	}
	return out, nil
}

func planStage02(cfg config.Config) []Scenario {
	var out []Scenario
	for _, t := range cfg.Stage02.Targets {
		for _, alg := range config.Algorithms {
			prefix := config.RoutePrefix(alg)
			for _, size := range cfg.PayloadBytes {
				out = append(out, Scenario{
					Name:         fmt.Sprintf("s02-cold-sign-%s-%dmb-%dB", alg, t.MemoryMB, size),
					Stage:        "02",
					Kind:         KindColdStart,
					Algorithm:    alg,
					Operation:    OpSign,
					MemoryMB:     t.MemoryMB,
					PayloadBytes: size,
					Concurrency:  1,
					Requests:     cfg.ColdStartRequests,
					Gap:          cfg.ColdStartGap,
					Method:       http.MethodPost,
					URL:          "/token/" + prefix + "/sign",
					baseURL:      t.BaseURL,
				})
				for _, c := range cfg.ConcurrencyLevels {
					out = append(out,
						Scenario{
							Name:         fmt.Sprintf("s02-warm-sign-%s-%dmb-%dB-c%d", alg, t.MemoryMB, size, c),
							Stage:        "02",
							Kind:         KindWarm,
							Algorithm:    alg,
							Operation:    OpSign,
							MemoryMB:     t.MemoryMB,
							PayloadBytes: size,
							Concurrency:  c,
							Requests:     cfg.RequestsPerScenario,
							Method:       http.MethodPost,
							URL:          "/token/" + prefix + "/sign",
							baseURL:      t.BaseURL,
						},
						Scenario{
							Name:         fmt.Sprintf("s02-warm-verify-%s-%dmb-%dB-c%d", alg, t.MemoryMB, size, c),
							Stage:        "02",
							Kind:         KindWarm,
							Algorithm:    alg,
							Operation:    OpVerify,
							MemoryMB:     t.MemoryMB,
							PayloadBytes: size,
							Concurrency:  c,
							Requests:     cfg.RequestsPerScenario,
							Method:       http.MethodPost,
							URL:          "/token/" + prefix + "/verify",
							baseURL:      t.BaseURL,
						},
					)
				}
			}
		}
	}
	return out
}

func planStage03(cfg config.Config) []Scenario {
	var out []Scenario
	mem := cfg.Stage03.MemoryMB
	base := cfg.Stage03.APIBaseURL
	for _, alg := range config.Algorithms {
		prefix := config.RoutePrefix(alg)
		for _, size := range cfg.PayloadBytes {
			out = append(out, Scenario{
				Name:         fmt.Sprintf("s03-cold-issue-%s-%dB", alg, size),
				Stage:        "03",
				Kind:         KindColdStart,
				Algorithm:    alg,
				Operation:    OpIssue,
				MemoryMB:     mem,
				PayloadBytes: size,
				Concurrency:  1,
				Requests:     cfg.ColdStartRequests,
				Gap:          cfg.ColdStartGap,
				Method:       http.MethodPost,
				URL:          "/auth/" + prefix + "/token",
				baseURL:      base,
			})
			for _, c := range cfg.ConcurrencyLevels {
				out = append(out,
					Scenario{
						Name:         fmt.Sprintf("s03-warm-issue-%s-%dB-c%d", alg, size, c),
						Stage:        "03",
						Kind:         KindWarm,
						Algorithm:    alg,
						Operation:    OpIssue,
						MemoryMB:     mem,
						PayloadBytes: size,
						Concurrency:  c,
						Requests:     cfg.RequestsPerScenario,
						Method:       http.MethodPost,
						URL:          "/auth/" + prefix + "/token",
						baseURL:      base,
					},
					Scenario{
						Name:         fmt.Sprintf("s03-auth-post-%s-%dB-c%d", alg, size, c),
						Stage:        "03",
						Kind:         KindWarm,
						Algorithm:    alg,
						Operation:    OpAuthPOST,
						MemoryMB:     mem,
						PayloadBytes: size,
						Concurrency:  c,
						Requests:     cfg.RequestsPerScenario,
						Method:       http.MethodPost,
						URL:          "/" + prefix + "/records",
						baseURL:      base,
					},
					Scenario{
						Name:         fmt.Sprintf("s03-auth-get-%s-%dB-c%d", alg, size, c),
						Stage:        "03",
						Kind:         KindWarm,
						Algorithm:    alg,
						Operation:    OpAuthGET,
						MemoryMB:     mem,
						PayloadBytes: size,
						Concurrency:  c,
						Requests:     cfg.RequestsPerScenario,
						Method:       http.MethodGet,
						URL:          "/" + prefix + "/records",
						baseURL:      base,
					},
				)
			}
		}
	}
	return out
}

// Run executes all planned scenarios. It never writes tokens to the report.
func (r *Runner) Run(ctx context.Context) (Report, error) {
	scenarios, err := Plan(r.cfg)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		Kind:      "client_http",
		Generated: r.now().UTC(),
		Region:    r.cfg.Region,
	}
	rep.Warnings = append(rep.Warnings,
		"client_http latency is NOT Lambda Duration, Billed Duration or Init Duration",
		"cold_start scenarios use concurrency=1 and a gap; they do not by themselves force a new Lambda execution environment",
	)
	for _, sc := range scenarios {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		res, err := r.runScenario(ctx, sc)
		if err != nil {
			return rep, err
		}
		rep.Results = append(rep.Results, res)
	}
	return rep, nil
}

func (r *Runner) runScenario(ctx context.Context, sc Scenario) (Result, error) {
	_, body, err := payload.ExactJSON(sc.PayloadBytes)
	if err != nil {
		return Result{}, err
	}

	var token string
	var recordID string
	needToken := sc.Operation == OpVerify || sc.Operation == OpAuthPOST || sc.Operation == OpAuthGET
	if needToken {
		token, err = r.issueToken(ctx, sc, body)
		if err != nil {
			return Result{Scenario: sc, Notes: "setup_token_failed: " + err.Error()}, nil
		}
	}
	var setupNotes []string
	if sc.Operation == OpAuthGET {
		recordID, err = r.createRecord(ctx, sc, token)
		if err != nil {
			recordID = "setup-failed"
			setupNotes = append(setupNotes, "setup_record_failed: "+err.Error())
		}
	}

	if sc.Kind == KindWarm && r.cfg.WarmupRequests > 0 {
		for range r.cfg.WarmupRequests {
			if _, err := r.one(ctx, sc, body, token, recordID); err != nil && ctx.Err() != nil {
				return Result{}, err
			}
		}
	}

	n := sc.Requests
	samples := make([]Sample, n)
	start := time.Now()
	if sc.Kind == KindColdStart || sc.Concurrency <= 1 {
		for i := range n {
			s, err := r.one(ctx, sc, body, token, recordID)
			if err != nil && ctx.Err() != nil {
				return Result{}, err
			}
			samples[i] = s
			if sc.Gap > 0 && i < n-1 {
				if err := sleep(ctx, sc.Gap); err != nil {
					return Result{}, err
				}
			}
		}
	} else {
		var idx atomic.Int64
		var wg sync.WaitGroup
		sem := make(chan struct{}, sc.Concurrency)
		for range n {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
			sem <- struct{}{}
			wg.Go(func() {
				defer func() { <-sem }()
				s, _ := r.one(ctx, sc, body, token, recordID)
				i := int(idx.Add(1) - 1)
				samples[i] = s
			})
		}
		wg.Wait()
	}
	elapsed := time.Since(start)
	res := Result{Scenario: sc, Stats: summarizeHTTP(samples, elapsed)}
	if sc.Algorithm == config.AlgMLDSA65 && sc.PayloadBytes == payload.Size4KB && (sc.Operation == OpAuthPOST || sc.Operation == OpAuthGET) {
		setupNotes = append(setupNotes, "caso-limite ML-DSA-65 + payload 4 KB no header Authorization; contar status_431 e status_403 (nao inferir causa alem do codigo HTTP observado)")
	}
	res.Notes = strings.Join(setupNotes, "; ")
	return res, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type tokenResp struct {
	Token string `json:"token"`
}

type recordResp struct {
	ID string `json:"id"`
}

func (r *Runner) issueToken(ctx context.Context, sc Scenario, body []byte) (string, error) {
	prefix := config.RoutePrefix(sc.Algorithm)
	var path string
	switch sc.Stage {
	case "02":
		path = "/token/" + prefix + "/sign"
	default:
		path = "/auth/" + prefix + "/token"
	}
	s, raw, err := r.do(ctx, sc.baseURL, http.MethodPost, path, body, "")
	if err != nil {
		return "", err
	}
	if s.Status != http.StatusOK {
		return "", fmt.Errorf("token endpoint status %d", s.Status)
	}
	var tr tokenResp
	if err := json.Unmarshal(raw, &tr); err != nil {
		return "", err
	}
	if tr.Token == "" {
		return "", fmt.Errorf("empty token in response")
	}
	return tr.Token, nil
}

func (r *Runner) createRecord(ctx context.Context, sc Scenario, token string) (string, error) {
	prefix := config.RoutePrefix(sc.Algorithm)
	s, raw, err := r.do(ctx, sc.baseURL, http.MethodPost, "/"+prefix+"/records", []byte(`{"body":"bench"}`), token)
	if err != nil {
		return "", err
	}
	if s.Status != http.StatusCreated && s.Status != http.StatusOK {
		return "", fmt.Errorf("create record status %d", s.Status)
	}
	var rr recordResp
	if err := json.Unmarshal(raw, &rr); err != nil {
		return "", err
	}
	if rr.ID == "" {
		return "", fmt.Errorf("empty record id")
	}
	return rr.ID, nil
}

func (r *Runner) one(ctx context.Context, sc Scenario, payloadJSON []byte, token, recordID string) (Sample, error) {
	var (
		method = sc.Method
		path   = sc.URL
		body   []byte
		auth   string
	)
	switch sc.Operation {
	case OpSign, OpIssue:
		body = payloadJSON
	case OpVerify:
		enc, err := json.Marshal(map[string]string{"token": token})
		if err != nil {
			return Sample{Err: err.Error()}, err
		}
		body = enc
	case OpAuthPOST:
		body = []byte(`{"body":"bench"}`)
		auth = token
	case OpAuthGET:
		path = sc.URL + "/" + recordID
		auth = token
	}
	s, _, err := r.do(ctx, sc.baseURL, method, path, body, auth)
	if err != nil && ctx.Err() != nil {
		return s, err
	}
	return s, nil
}

func (r *Runner) do(ctx context.Context, base, method, path string, body []byte, bearer string) (Sample, []byte, error) {
	reqCtx, cancel := context.WithTimeoutCause(ctx, r.cfg.RequestTimeout, errRequestTimeout)
	defer cancel()

	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	u := strings.TrimRight(base, "/") + path
	req, err := http.NewRequestWithContext(reqCtx, method, u, rdr)
	if err != nil {
		return Sample{Err: err.Error()}, nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	reqBytes := estimateRequestBytes(req, len(body))

	start := time.Now()
	resp, err := r.client.Do(req)
	lat := time.Since(start)
	if err != nil {
		s := Sample{Latency: lat, Err: classifyNetErr(err), RequestBytes: reqBytes}
		return s, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	s := Sample{
		Latency:       lat,
		Status:        resp.StatusCode,
		RequestBytes:  reqBytes,
		ResponseBytes: len(raw),
	}
	if resp.StatusCode >= 400 {
		s.Err = fmt.Sprintf("http_%d", resp.StatusCode)
	}
	return s, raw, nil
}

func classifyNetErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errRequestTimeout) {
		return "timeout"
	}
	if ue, ok := errors.AsType[*url.Error](err); ok {
		if ue.Timeout() {
			return "timeout"
		}
	}
	return "network"
}

func estimateRequestBytes(req *http.Request, bodyLen int) int {
	n := len(req.Method) + 1 + len(req.URL.RequestURI()) + 1 + len(req.Proto) + 2
	for k, vs := range req.Header {
		for _, v := range vs {
			n += len(k) + 2 + len(v) + 2
		}
	}
	if req.Host != "" && req.Header.Get("Host") == "" {
		n += len("Host") + 2 + len(req.Host) + 2
	}
	return n + 2 + bodyLen
}
