package config_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"apigw-authorizer/internal/config"
	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/token"
)

type fakeStore struct {
	values map[string]string
}

func (f *fakeStore) Get(_ context.Context, name string, _ bool) (string, error) {
	v, ok := f.values[name]
	if !ok {
		return "", errors.New("missing")
	}
	return v, nil
}

func TestLoadIssuerKeysEphemeral(t *testing.T) {
	keys, err := config.LoadIssuerKeys(t.Context(), config.Config{KeySource: config.KeySourceEphemeral}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1796472000, 0) }
	tok, err := token.Sign(keys.Ed25519, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(keys.Ed25519.Verifier(), tok, now); err != nil {
		t.Fatal(err)
	}
}

func TestLoadIssuerAndAuthorizerFromSSM(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlPub, mlPriv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := pqcrypto.NewEd25519Signer(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{values: map[string]string{
		"/ed/priv": base64.StdEncoding.EncodeToString(edPriv),
		"/ed/pub":  base64.StdEncoding.EncodeToString(edSigner.PublicKeyBytes()),
		"/ml/priv": base64.StdEncoding.EncodeToString(mlPriv.Bytes()),
		"/ml/pub":  base64.StdEncoding.EncodeToString(mlPub.Bytes()),
	}}
	issuer, err := config.LoadIssuerKeys(t.Context(), config.Config{
		KeySource:              config.KeySourceSSM,
		SSMEd25519PrivateParam: "/ed/priv",
		SSMMLDSA65PrivateParam: "/ml/priv",
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	authz, err := config.LoadAuthorizerVerifier(t.Context(), config.Config{
		KeySource:         config.KeySourceSSM,
		ExpectedAlgorithm: pqcrypto.AlgEd25519,
		SSMPublicKeyParam: "/ed/pub",
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1796472000, 0) }
	tok, err := token.Sign(issuer.Ed25519, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(authz.Verifier, tok, now); err != nil {
		t.Fatal(err)
	}

	mlAuthz, err := config.LoadAuthorizerVerifier(t.Context(), config.Config{
		KeySource:         config.KeySourceSSM,
		ExpectedAlgorithm: pqcrypto.AlgMLDSA65,
		SSMPublicKeyParam: "/ml/pub",
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	mlTok, err := token.Sign(issuer.MLDSA65, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.Verify(mlAuthz.Verifier, mlTok, now); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorizerRejectsEphemeral(t *testing.T) {
	_, err := config.LoadAuthorizerVerifier(t.Context(), config.Config{
		KeySource:         config.KeySourceEphemeral,
		ExpectedAlgorithm: pqcrypto.AlgEd25519,
	}, nil)
	if err == nil {
		t.Fatal("authorizer must not generate ephemeral keys")
	}
}
