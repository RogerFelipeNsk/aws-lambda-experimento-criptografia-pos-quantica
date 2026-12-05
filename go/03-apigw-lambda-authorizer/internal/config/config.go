// Package config loads process configuration and cryptographic material once at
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

	pqcrypto "apigw-authorizer/internal/crypto"
)

const (
	KeySourceEphemeral = "ephemeral"
	KeySourceSSM       = "ssm"
)

// Config is process-wide, non-secret runtime configuration.
type Config struct {
	Port                   string
	KeySource              string
	ExpectedAlgorithm      string
	SSMEd25519PrivateParam string
	SSMMLDSA65PrivateParam string
	SSMEd25519PublicParam  string
	SSMMLDSA65PublicParam  string
	SSMPublicKeyParam      string
	TableName              string
	MemoryMB               int
	AWSRegion              string
}

// ParameterStore is the SSM (or test double) surface. Values must never be logged.
type ParameterStore interface {
	Get(ctx context.Context, name string, decrypt bool) (string, error)
}

// IssuerKeys holds private-key signers loaded once at issuer startup.
type IssuerKeys struct {
	Ed25519 pqcrypto.Signer
	MLDSA65 pqcrypto.Signer
	Source  string
	InitUs  int64
}

// AuthorizerKeys holds the single public-key verifier for EXPECTED_ALGORITHM.
type AuthorizerKeys struct {
	Verifier  pqcrypto.Verifier
	Algorithm string
	InitUs    int64
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	memoryMB := 0
	if raw := strings.TrimSpace(os.Getenv("AWS_LAMBDA_FUNCTION_MEMORY_SIZE")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return Config{}, fmt.Errorf("config: AWS_LAMBDA_FUNCTION_MEMORY_SIZE: %w", err)
		}
		memoryMB = n
	}
	source := cmp.Or(os.Getenv("KEY_SOURCE"), KeySourceSSM)
	switch source {
	case KeySourceEphemeral, KeySourceSSM:
	default:
		return Config{}, fmt.Errorf("config: unsupported KEY_SOURCE %q", source)
	}
	return Config{
		Port:                   cmp.Or(os.Getenv("PORT"), "8080"),
		KeySource:              source,
		ExpectedAlgorithm:      os.Getenv("EXPECTED_ALGORITHM"),
		SSMEd25519PrivateParam: os.Getenv("SSM_ED25519_PRIVATE_KEY_PARAM"),
		SSMMLDSA65PrivateParam: os.Getenv("SSM_MLDSA65_PRIVATE_KEY_PARAM"),
		SSMEd25519PublicParam:  os.Getenv("SSM_ED25519_PUBLIC_KEY_PARAM"),
		SSMMLDSA65PublicParam:  os.Getenv("SSM_MLDSA65_PUBLIC_KEY_PARAM"),
		SSMPublicKeyParam:      os.Getenv("SSM_PUBLIC_KEY_PARAM"),
		TableName:              os.Getenv("TABLE_NAME"),
		MemoryMB:               memoryMB,
		AWSRegion:              cmp.Or(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")),
	}, nil
}

// LoadIssuerKeys loads both private keys (SSM SecureString) or generates ephemeral pairs for local tests.
func LoadIssuerKeys(ctx context.Context, cfg Config, store ParameterStore) (IssuerKeys, error) {
	start := time.Now()
	var keys IssuerKeys
	var err error
	switch cfg.KeySource {
	case KeySourceEphemeral:
		keys, err = generateEphemeralIssuer()
	case KeySourceSSM:
		if store == nil {
			return IssuerKeys{}, fmt.Errorf("config: ParameterStore is required when KEY_SOURCE=ssm")
		}
		if cfg.SSMEd25519PrivateParam == "" || cfg.SSMMLDSA65PrivateParam == "" {
			return IssuerKeys{}, fmt.Errorf("config: SSM_*_PRIVATE_KEY_PARAM required for issuer")
		}
		keys, err = loadIssuerFromStore(ctx, cfg, store)
	default:
		return IssuerKeys{}, fmt.Errorf("config: unsupported KEY_SOURCE %q", cfg.KeySource)
	}
	if err != nil {
		return IssuerKeys{}, err
	}
	keys.Source = cfg.KeySource
	keys.InitUs = time.Since(start).Microseconds()
	return keys, nil
}

// LoadAuthorizerVerifier loads only the public key for EXPECTED_ALGORITHM.
func LoadAuthorizerVerifier(ctx context.Context, cfg Config, store ParameterStore) (AuthorizerKeys, error) {
	start := time.Now()
	alg := cfg.ExpectedAlgorithm
	if alg != pqcrypto.AlgEd25519 && alg != pqcrypto.AlgMLDSA65 {
		return AuthorizerKeys{}, fmt.Errorf("config: EXPECTED_ALGORITHM must be %s or %s", pqcrypto.AlgEd25519, pqcrypto.AlgMLDSA65)
	}

	var (
		v   pqcrypto.Verifier
		err error
	)
	switch cfg.KeySource {
	case KeySourceEphemeral:
		return AuthorizerKeys{}, fmt.Errorf("config: authorizer cannot use KEY_SOURCE=ephemeral; inject a verifier in tests or load SSM public key")
	case KeySourceSSM:
		if store == nil {
			return AuthorizerKeys{}, fmt.Errorf("config: ParameterStore is required when KEY_SOURCE=ssm")
		}
		name := cmp.Or(cfg.SSMPublicKeyParam, publicParamFor(cfg, alg))
		if name == "" {
			return AuthorizerKeys{}, fmt.Errorf("config: SSM public key parameter name required for %s", alg)
		}
		encoded, err := store.Get(ctx, name, false)
		if err != nil {
			return AuthorizerKeys{}, fmt.Errorf("config: public key ssm: %w", err)
		}
		v, err = verifierFromPublicMaterial(alg, encoded)
		if err != nil {
			return AuthorizerKeys{}, err
		}
	default:
		return AuthorizerKeys{}, fmt.Errorf("config: unsupported KEY_SOURCE %q", cfg.KeySource)
	}
	if err != nil {
		return AuthorizerKeys{}, err
	}
	return AuthorizerKeys{Verifier: v, Algorithm: alg, InitUs: time.Since(start).Microseconds()}, nil
}

func publicParamFor(cfg Config, alg string) string {
	switch alg {
	case pqcrypto.AlgEd25519:
		return cfg.SSMEd25519PublicParam
	case pqcrypto.AlgMLDSA65:
		return cfg.SSMMLDSA65PublicParam
	default:
		return ""
	}
}

func generateEphemeralIssuer() (IssuerKeys, error) {
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		return IssuerKeys{}, err
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		return IssuerKeys{}, err
	}
	return IssuerKeys{Ed25519: ed, MLDSA65: ml}, nil
}

func loadIssuerFromStore(ctx context.Context, cfg Config, store ParameterStore) (IssuerKeys, error) {
	edRaw, err := store.Get(ctx, cfg.SSMEd25519PrivateParam, true)
	if err != nil {
		return IssuerKeys{}, fmt.Errorf("config: ed25519 private ssm: %w", err)
	}
	mlRaw, err := store.Get(ctx, cfg.SSMMLDSA65PrivateParam, true)
	if err != nil {
		return IssuerKeys{}, fmt.Errorf("config: mldsa65 private ssm: %w", err)
	}
	ed, err := signerFromEd25519Material(edRaw)
	if err != nil {
		return IssuerKeys{}, err
	}
	ml, err := signerFromMLDSA65Material(mlRaw)
	if err != nil {
		return IssuerKeys{}, err
	}
	return IssuerKeys{Ed25519: ed, MLDSA65: ml}, nil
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

func verifierFromPublicMaterial(alg, encoded string) (pqcrypto.Verifier, error) {
	raw, err := decodeKeyMaterial(encoded)
	if err != nil {
		return nil, fmt.Errorf("config: public key: %w", err)
	}
	defer clear(raw)
	switch alg {
	case pqcrypto.AlgEd25519:
		return pqcrypto.ParseEd25519Public(raw)
	case pqcrypto.AlgMLDSA65:
		return pqcrypto.ParseMLDSA65Public(raw)
	default:
		return nil, fmt.Errorf("config: unsupported algorithm %q", alg)
	}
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
