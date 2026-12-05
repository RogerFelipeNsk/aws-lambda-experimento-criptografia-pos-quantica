package config_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"token-api-lambda/internal/config"
	pqcrypto "token-api-lambda/internal/crypto"
	"token-api-lambda/internal/token"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("KEY_SOURCE", "")
	t.Setenv("AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "")
	t.Setenv("SSM_ED25519_PRIVATE_KEY_PARAM", "")
	t.Setenv("SSM_MLDSA65_PRIVATE_KEY_PARAM", "")

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != "8080" {
		t.Fatalf("PORT: got %q want 8080", cfg.Port)
	}
	if cfg.KeySource != config.KeySourceEphemeral {
		t.Fatalf("KEY_SOURCE: got %q want ephemeral", cfg.KeySource)
	}
	if cfg.MemoryMB != 0 {
		t.Fatalf("memory: got %d want 0", cfg.MemoryMB)
	}
}

func TestLoadCustomEnv(t *testing.T) {
	t.Setenv("PORT", "9090")
	t.Setenv("KEY_SOURCE", "ssm")
	t.Setenv("AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "1024")
	t.Setenv("SSM_ED25519_PRIVATE_KEY_PARAM", "/pqc/ed25519/private")
	t.Setenv("SSM_MLDSA65_PRIVATE_KEY_PARAM", "/pqc/mldsa65/private")
	t.Setenv("AWS_REGION", "us-east-1")

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != "9090" || cfg.KeySource != config.KeySourceSSM || cfg.MemoryMB != 1024 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.SSMEd25519Param != "/pqc/ed25519/private" || cfg.AWSRegion != "us-east-1" {
		t.Fatalf("ssm/region: %+v", cfg)
	}
}

func TestLoadRejectsUnknownKeySource(t *testing.T) {
	t.Setenv("KEY_SOURCE", "kms")
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error for unsupported KEY_SOURCE")
	}
}

func TestLoadSSMRequiresParameterNames(t *testing.T) {
	t.Setenv("KEY_SOURCE", "ssm")
	t.Setenv("SSM_ED25519_PRIVATE_KEY_PARAM", "")
	t.Setenv("SSM_MLDSA65_PRIVATE_KEY_PARAM", "")
	if _, err := config.Load(); err == nil {
		t.Fatal("expected error when SSM parameter names are missing")
	}
}

func TestLoadKeysEphemeralOnce(t *testing.T) {
	ctx := t.Context()
	cfg := config.Config{KeySource: config.KeySourceEphemeral}
	keys, err := config.LoadKeys(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Ed25519 == nil || keys.MLDSA65 == nil {
		t.Fatal("signers must be populated")
	}
	if keys.InitUs < 0 {
		t.Fatalf("init duration must be non-negative, got %d", keys.InitUs)
	}

	edTok, err := token.Sign(keys.Ed25519, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	mlTok, err := token.Sign(keys.MLDSA65, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1796472000, 0) }
	if _, err := token.Verify(keys.Ed25519.Verifier(), edTok, now); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(keys.MLDSA65.Verifier(), mlTok, now); err != nil {
		t.Fatal(err)
	}
}

func TestLoadKeysSSM(t *testing.T) {
	ctx := t.Context()
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlPub, mlPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	store := &fakeStore{values: map[string]string{
		"/pqc/ed25519/private": base64.StdEncoding.EncodeToString(edPriv),
		"/pqc/mldsa65/private": base64.StdEncoding.EncodeToString(mlPriv.Bytes()),
	}}
	cfg := config.Config{
		KeySource:       config.KeySourceSSM,
		SSMEd25519Param: "/pqc/ed25519/private",
		SSMMLDSA65Param: "/pqc/mldsa65/private",
	}
	keys, err := config.LoadKeys(ctx, cfg, store)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("ssm-injected")
	edSig, err := keys.Ed25519.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	edVerifier, err := pqcrypto.NewEd25519Verifier(edPriv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := edVerifier.Verify(msg, edSig); err != nil {
		t.Fatal(err)
	}

	mlSig, err := keys.MLDSA65.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	mlVerifier, err := pqcrypto.NewMLDSA65Verifier(mlPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := mlVerifier.Verify(msg, mlSig); err != nil {
		t.Fatal(err)
	}
}

func TestLoadKeysSSMRequiresStore(t *testing.T) {
	_, err := config.LoadKeys(t.Context(), config.Config{KeySource: config.KeySourceSSM}, nil)
	if err == nil {
		t.Fatal("expected error when SSM store is nil")
	}
}

func TestLoadKeysSSMInvalidMaterial(t *testing.T) {
	store := &fakeStore{values: map[string]string{
		"ed": base64.StdEncoding.EncodeToString([]byte("too-short")),
		"ml": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 8)),
	}}
	cfg := config.Config{
		KeySource:       config.KeySourceSSM,
		SSMEd25519Param: "ed",
		SSMMLDSA65Param: "ml",
	}
	_, err := config.LoadKeys(t.Context(), cfg, store)
	if !errors.Is(err, pqcrypto.ErrInvalidKey) {
		t.Fatalf("got %v, want ErrInvalidKey", err)
	}
}

type fakeStore struct {
	values map[string]string
	err    error
}

func (f *fakeStore) GetDecrypted(_ context.Context, name string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	v, ok := f.values[name]
	if !ok {
		return "", errors.New("missing parameter")
	}
	return v, nil
}
