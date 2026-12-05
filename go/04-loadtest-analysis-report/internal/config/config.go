// Package config loads the load-test / CloudWatch collection scenario file.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	AlgEd25519 = "ed25519"
	AlgMLDSA65 = "mldsa65"

	PathEd25519 = "ed25519"
	PathMLDSA   = "mldsa"
)

// Algorithms exercised on every stage.
var Algorithms = []string{AlgEd25519, AlgMLDSA65}

// File is the JSON shape of configs/scenarios.example.json.
type File struct {
	Region              string  `json:"region"`
	RequestTimeout      string  `json:"request_timeout"`
	ConcurrencyLevels   []int   `json:"concurrency_levels"`
	PayloadBytes        []int   `json:"payload_bytes"`
	WarmupRequests      int     `json:"warmup_requests"`
	RequestsPerScenario int     `json:"requests_per_scenario"`
	ColdStartRequests   int     `json:"cold_start_requests"`
	ColdStartGap        string  `json:"cold_start_gap"`
	MaxTotalRequests    int     `json:"max_total_requests"`
	Stage02             Stage02 `json:"stage02"`
	Stage03             Stage03 `json:"stage03"`
}

// Stage02 is Function URL load against the Etapa 02 Lambdas.
type Stage02 struct {
	Enabled bool            `json:"enabled"`
	Targets []Stage02Target `json:"targets"`
}

// Stage02Target is one memory profile.
type Stage02Target struct {
	MemoryMB int    `json:"memory_mb"`
	BaseURL  string `json:"base_url"`
	LogGroup string `json:"log_group"`
}

// Stage03 is HTTP API v2 + authorizer + DynamoDB.
type Stage03 struct {
	Enabled    bool             `json:"enabled"`
	APIBaseURL string           `json:"api_base_url"`
	MemoryMB   int              `json:"memory_mb"`
	LogGroups  Stage03LogGroups `json:"log_groups"`
}

// Stage03LogGroups names CloudWatch log groups without account IDs.
type Stage03LogGroups struct {
	Issuer            string `json:"issuer"`
	AuthorizerEd25519 string `json:"authorizer_ed25519"`
	AuthorizerMLDSA65 string `json:"authorizer_mldsa65"`
	API               string `json:"api"`
}

// Config is the parsed, validated runtime configuration.
type Config struct {
	Region              string
	RequestTimeout      time.Duration
	ConcurrencyLevels   []int
	PayloadBytes        []int
	WarmupRequests      int
	RequestsPerScenario int
	ColdStartRequests   int
	ColdStartGap        time.Duration
	MaxTotalRequests    int
	Stage02             Stage02
	Stage03             Stage03
}

var accountID = regexp.MustCompile(`\b\d{12}\b`)

// Load reads and validates a scenario file.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := rejectSecrets(raw); err != nil {
		return Config{}, err
	}
	return f.toConfig()
}

func (f File) toConfig() (Config, error) {
	timeout, err := parseDuration(f.RequestTimeout, 15*time.Second)
	if err != nil {
		return Config{}, fmt.Errorf("request_timeout: %w", err)
	}
	gap, err := parseDuration(f.ColdStartGap, 15*time.Second)
	if err != nil {
		return Config{}, fmt.Errorf("cold_start_gap: %w", err)
	}
	cfg := Config{
		Region:              strings.TrimSpace(f.Region),
		RequestTimeout:      timeout,
		ConcurrencyLevels:   f.ConcurrencyLevels,
		PayloadBytes:        f.PayloadBytes,
		WarmupRequests:      f.WarmupRequests,
		RequestsPerScenario: f.RequestsPerScenario,
		ColdStartRequests:   f.ColdStartRequests,
		ColdStartGap:        gap,
		MaxTotalRequests:    f.MaxTotalRequests,
		Stage02:             f.Stage02,
		Stage03:             f.Stage03,
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if len(cfg.ConcurrencyLevels) == 0 {
		cfg.ConcurrencyLevels = []int{1, 5, 10, 25}
	}
	if len(cfg.PayloadBytes) == 0 {
		cfg.PayloadBytes = []int{256, 1024, 4096}
	}
	if cfg.RequestsPerScenario <= 0 {
		cfg.RequestsPerScenario = 20
	}
	if cfg.ColdStartRequests <= 0 {
		cfg.ColdStartRequests = 5
	}
	if cfg.WarmupRequests < 0 {
		cfg.WarmupRequests = 0
	}
	if cfg.MaxTotalRequests <= 0 {
		cfg.MaxTotalRequests = 5000
	}
	if cfg.Stage03.MemoryMB <= 0 {
		cfg.Stage03.MemoryMB = 1024
	}
	if err := cfg.validateEnabledTargets(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func parseDuration(s string, fallback time.Duration) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive")
	}
	return d, nil
}

func rejectSecrets(raw []byte) error {
	if accountID.Match(raw) {
		return fmt.Errorf("config contains a 12-digit number that looks like an AWS account ID; refuse to load")
	}
	lower := strings.ToLower(string(raw))
	for _, banned := range []string{"aws_access_key", "aws_secret", "session_token"} {
		if strings.Contains(lower, banned) {
			return fmt.Errorf("config must not contain credentials (%s)", banned)
		}
	}
	return nil
}

func (c Config) validateEnabledTargets() error {
	if c.Stage02.Enabled {
		if len(c.Stage02.Targets) == 0 {
			return fmt.Errorf("stage02.enabled but no targets")
		}
		for _, t := range c.Stage02.Targets {
			if t.MemoryMB != 512 && t.MemoryMB != 1024 && t.MemoryMB != 2048 {
				return fmt.Errorf("stage02 memory_mb=%d is not 512, 1024 or 2048", t.MemoryMB)
			}
			if err := requireLiveURL("stage02.base_url", t.BaseURL); err != nil {
				return err
			}
		}
	}
	if c.Stage03.Enabled {
		if err := requireLiveURL("stage03.api_base_url", c.Stage03.APIBaseURL); err != nil {
			return err
		}
	}
	return nil
}

func requireLiveURL(field, u string) error {
	u = strings.TrimSpace(u)
	if u == "" {
		return fmt.Errorf("%s is empty", field)
	}
	if strings.Contains(u, "<") || strings.Contains(u, ">") {
		return fmt.Errorf("%s still contains a placeholder; copy scenarios.example.json to scenarios.local.json and fill tofu outputs (do not commit)", field)
	}
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1") && !strings.HasPrefix(u, "http://localhost") {
		return fmt.Errorf("%s must be https or loopback http", field)
	}
	return nil
}

// RoutePrefix maps algorithm id to the HTTP path segment used by stages 02 and 03.
func RoutePrefix(alg string) string {
	if alg == AlgMLDSA65 {
		return PathMLDSA
	}
	return PathEd25519
}

// PlaceholderLogGroup reports whether a log group name is still a template.
func PlaceholderLogGroup(name string) bool {
	return name == "" || strings.Contains(name, "<") || strings.Contains(name, ">")
}
