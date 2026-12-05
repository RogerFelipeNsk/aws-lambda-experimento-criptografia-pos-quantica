// Package config loads process configuration and cryptographic keys once at
// startup. Handlers must never generate or reload keys per request.
package config

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	pqcrypto "token-api-lambda/internal/crypto"
)

// KeySource identifies where private key material is obtained.
type KeySource string

const (
	// KeySourceEphemeral generates a fresh in-memory key pair per algorithm at process start.
	KeySourceEphemeral KeySource = "ephemeral"
	// KeySourceSSM loads Base64 private keys from AWS SSM Parameter Store (SecureString, decrypted).
	KeySourceSSM KeySource = "ssm"
)

// Config is process-wide, non-secret runtime configuration.
type Config struct {
	Port            string
	KeySource       KeySource
	SSMEd25519Param string
	SSMMLDSA65Param string
	MemoryMB        int
	AWSRegion       string
}

// Keys holds signers bound to key material loaded exactly once at startup.
type Keys struct {
	Ed25519 pqcrypto.Signer
	MLDSA65 pqcrypto.Signer
	Source  KeySource
	InitUs  int64
}

// ParameterStore is the SSM (or test double) surface used when KEY_SOURCE=ssm.
// Implementations must never log parameter values.
type ParameterStore interface {
	GetDecrypted(ctx context.Context, name string) (string, error)
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	port := cmp.Or(os.Getenv("PORT"), "8080")
	source := KeySource(cmp.Or(os.Getenv("KEY_SOURCE"), string(KeySourceEphemeral)))
	switch source {
	case KeySourceEphemeral, KeySourceSSM:
	default:
		return Config{}, fmt.Errorf("config: unsupported KEY_SOURCE %q (want ephemeral or ssm)", source)
	}

	memoryMB := 0
	if raw := strings.TrimSpace(os.Getenv("AWS_LAMBDA_FUNCTION_MEMORY_SIZE")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("config: AWS_LAMBDA_FUNCTION_MEMORY_SIZE: %w", err)
		}
		memoryMB = n
	}

	cfg := Config{
		Port:            port,
		KeySource:       source,
		SSMEd25519Param: os.Getenv("SSM_ED25519_PRIVATE_KEY_PARAM"),
		SSMMLDSA65Param: os.Getenv("SSM_MLDSA65_PRIVATE_KEY_PARAM"),
		MemoryMB:        memoryMB,
		AWSRegion:       cmp.Or(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")),
	}
	if source == KeySourceSSM {
		if cfg.SSMEd25519Param == "" || cfg.SSMMLDSA65Param == "" {
			return Config{}, fmt.Errorf("config: SSM_ED25519_PRIVATE_KEY_PARAM and SSM_MLDSA65_PRIVATE_KEY_PARAM are required when KEY_SOURCE=ssm")
		}
	}
	return cfg, nil
}

// LoadKeys generates or loads both algorithm key pairs exactly once for this process.
// Duration is wall time of key acquisition only (not mixed with sign/verify).
func LoadKeys(ctx context.Context, cfg Config, store ParameterStore) (Keys, error) {
	start := time.Now()
	var (
		keys Keys
		err  error
	)
	switch cfg.KeySource {
	case KeySourceEphemeral:
		keys, err = generateEphemeral()
	case KeySourceSSM:
		if store == nil {
			return Keys{}, fmt.Errorf("config: ParameterStore is required when KEY_SOURCE=ssm")
		}
		keys, err = loadFromStore(ctx, cfg, store)
	default:
		return Keys{}, fmt.Errorf("config: unsupported KEY_SOURCE %q", cfg.KeySource)
	}
	if err != nil {
		return Keys{}, err
	}
	keys.Source = cfg.KeySource
	keys.InitUs = time.Since(start).Microseconds()
	return keys, nil
}

func generateEphemeral() (Keys, error) {
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		return Keys{}, err
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		return Keys{}, err
	}
	return Keys{Ed25519: ed, MLDSA65: ml}, nil
}

func loadFromStore(ctx context.Context, cfg Config, store ParameterStore) (Keys, error) {
	edRaw, err := store.GetDecrypted(ctx, cfg.SSMEd25519Param)
	if err != nil {
		return Keys{}, fmt.Errorf("config: ed25519 ssm: %w", err)
	}
	mlRaw, err := store.GetDecrypted(ctx, cfg.SSMMLDSA65Param)
	if err != nil {
		return Keys{}, fmt.Errorf("config: mldsa65 ssm: %w", err)
	}
	ed, err := signerFromEd25519Material(edRaw)
	if err != nil {
		return Keys{}, err
	}
	ml, err := signerFromMLDSA65Material(mlRaw)
	if err != nil {
		return Keys{}, err
	}
	return Keys{Ed25519: ed, MLDSA65: ml}, nil
}

func signerFromEd25519Material(encoded string) (pqcrypto.Signer, error) {
	raw, err := decodeKeyMaterial(encoded)
	if err != nil {
		return nil, fmt.Errorf("config: ed25519 key: %w", err)
	}
	defer clear(raw)

	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(raw)
	default:
		return nil, fmt.Errorf("%w: ed25519 private key length %d", pqcrypto.ErrInvalidKey, len(raw))
	}
	return pqcrypto.NewEd25519Signer(priv)
}

func signerFromMLDSA65Material(encoded string) (pqcrypto.Signer, error) {
	raw, err := decodeKeyMaterial(encoded)
	if err != nil {
		return nil, fmt.Errorf("config: mldsa65 key: %w", err)
	}
	defer clear(raw)

	priv := new(mldsa65.PrivateKey)
	if err := priv.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("%w: mldsa65 unmarshal: %v", pqcrypto.ErrInvalidKey, err)
	}
	return pqcrypto.NewMLDSA65Signer(priv)
}

func decodeKeyMaterial(encoded string) ([]byte, error) {
	s := strings.TrimSpace(encoded)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%w: key material is not standard Base64", pqcrypto.ErrInvalidKey)
		}
	}
	return raw, nil
}
