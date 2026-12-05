package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExample(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "configs", "scenarios.example.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, `"profile"`) {
		t.Fatal("example config must not hardcode an AWS profile; use AWS_PROFILE or -profile")
	}
	if accountID.Match(raw) {
		t.Fatal("example config must not contain a 12-digit account ID")
	}
	for _, needle := range []string{"lambda-url.", "execute-api."} {
		if strings.Contains(text, needle) && !strings.Contains(text, "<") {
			t.Fatalf("example config looks like a real AWS URL (%s)", needle)
		}
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Stage02.Enabled || cfg.Stage03.Enabled {
		t.Fatal("example config must keep both stages disabled")
	}
	if cfg.Region != "us-east-1" {
		t.Fatalf("region=%s", cfg.Region)
	}
	if len(cfg.ConcurrencyLevels) != 4 {
		t.Fatalf("concurrency=%v", cfg.ConcurrencyLevels)
	}
}

func TestRejectAccountID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	body := `{"region":"us-east-1","stage02":{"enabled":false},"stage03":{"enabled":false},"note":"123456789012"}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected account ID rejection")
	}
}

func TestEnabledPlaceholderRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	body := `{
		"region":"us-east-1",
		"stage02":{"enabled":true,"targets":[{"memory_mb":512,"base_url":"https://<FUNCTION_URL_512>/"}]},
		"stage03":{"enabled":false}
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected placeholder URL rejection")
	}
}

func TestLocalhostAllowedWhenEnabled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "ok.json")
	body := `{
		"region":"us-east-1",
		"concurrency_levels":[1],
		"payload_bytes":[256],
		"requests_per_scenario":2,
		"stage02":{"enabled":true,"targets":[{"memory_mb":512,"base_url":"http://127.0.0.1:8080"}]},
		"stage03":{"enabled":false}
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Stage02.Enabled {
		t.Fatal("expected enabled")
	}
}

func TestRoutePrefix(t *testing.T) {
	t.Parallel()
	if RoutePrefix(AlgEd25519) != PathEd25519 {
		t.Fatal(RoutePrefix(AlgEd25519))
	}
	if RoutePrefix(AlgMLDSA65) != PathMLDSA {
		t.Fatal(RoutePrefix(AlgMLDSA65))
	}
}
