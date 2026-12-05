package authz_test

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"

	"apigw-authorizer/internal/authz"
	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/headersize"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/token"
)

func bearerEvent(compact string) events.APIGatewayV2CustomAuthorizerV2Request {
	return events.APIGatewayV2CustomAuthorizerV2Request{
		Headers:        map[string]string{"authorization": headersize.BearerPrefix + compact},
		IdentitySource: []string{headersize.BearerPrefix + compact},
	}
}

func TestAuthorizerAcceptsValidToken(t *testing.T) {
	t.Parallel()
	now := func() time.Time { return time.Unix(1796472000, 0) }
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			compact, err := token.Sign(signer, token.DefaultPayload())
			if err != nil {
				t.Fatal(err)
			}
			a := authz.New(authz.Options{Verifier: signer.Verifier(), Now: now})
			out, err := a.Handle(t.Context(), bearerEvent(compact))
			if err != nil {
				t.Fatal(err)
			}
			if !out.IsAuthorized {
				t.Fatal("expected authorized")
			}
			if out.Context["sub"] != "user-123" || out.Context["alg"] != impl.Algorithm {
				t.Fatalf("context: %+v", out.Context)
			}
		})
	}
}

func TestAuthorizerRejectsMissingBearer(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	a := authz.New(authz.Options{Verifier: ed.Verifier()})
	compact, err := token.Sign(ed, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.Handle(t.Context(), events.APIGatewayV2CustomAuthorizerV2Request{
		Headers: map[string]string{"authorization": compact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("token without Bearer prefix must be denied")
	}
}

func TestAuthorizerRejectsMissingHeader(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	a := authz.New(authz.Options{Verifier: ed.Verifier()})
	out, err := a.Handle(t.Context(), events.APIGatewayV2CustomAuthorizerV2Request{})
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("missing Authorization must be denied")
	}
}

func TestAuthorizerRejectsTamperedExpiredTruncated(t *testing.T) {
	t.Parallel()
	now := func() time.Time { return time.Unix(1796472000, 0) }
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	compact, err := token.Sign(ed, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	a := authz.New(authz.Options{Verifier: ed.Verifier(), Now: now})

	parts, err := token.Decode(compact)
	if err != nil {
		t.Fatal(err)
	}
	tamperedJSON := bytes.Clone(parts.PayloadJSON)
	tamperedJSON[0] ^= 0x01
	tampered := parts.Alg + "." + base64.RawURLEncoding.EncodeToString(tamperedJSON) + "." + base64.RawURLEncoding.EncodeToString(parts.Signature)
	out, err := a.Handle(t.Context(), bearerEvent(tampered))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("tampered payload must be denied")
	}

	short := parts.Alg + "." + parts.PayloadEncoded + "." + base64.RawURLEncoding.EncodeToString(parts.Signature[:8])
	out, err = a.Handle(t.Context(), bearerEvent(short))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("truncated signature must be denied")
	}

	expired := authz.New(authz.Options{
		Verifier: ed.Verifier(),
		Now:      func() time.Time { return time.Unix(token.DefaultPayload().Exp, 0) },
	})
	out, err = expired.Handle(t.Context(), bearerEvent(compact))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("expired token must be denied")
	}
}

func TestAuthorizerRejectsAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	now := func() time.Time { return time.Unix(1796472000, 0) }
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	edTok, err := token.Sign(ed, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	mlTok, err := token.Sign(ml, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}

	edAuth := authz.New(authz.Options{Verifier: ed.Verifier(), Now: now})
	mlAuth := authz.New(authz.Options{Verifier: ml.Verifier(), Now: now})

	out, err := edAuth.Handle(t.Context(), bearerEvent(mlTok))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("mldsa token must not pass ed25519 authorizer")
	}
	out, err = mlAuth.Handle(t.Context(), bearerEvent(edTok))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("ed25519 token must not pass mldsa authorizer")
	}

	_, rest, ok := strings.Cut(edTok, ".")
	if !ok {
		t.Fatal("ed25519 token missing separator")
	}
	swapped := pqcrypto.AlgMLDSA65 + "." + rest
	out, err = mlAuth.Handle(t.Context(), bearerEvent(swapped))
	if err != nil {
		t.Fatal(err)
	}
	if out.IsAuthorized {
		t.Fatal("swapped header must not pass foreign authorizer")
	}
}

func TestAuthorizerLogsDoNotContainToken(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	compact, err := token.Sign(ed, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	var logs, emf bytes.Buffer
	a := authz.New(authz.Options{
		Verifier: ed.Verifier(),
		Log:      observability.New(&logs, &emf, 512),
		Now:      func() time.Time { return time.Unix(1796472000, 0) },
	})
	if _, err := a.Handle(t.Context(), bearerEvent(compact)); err != nil {
		t.Fatal(err)
	}
	combined := logs.String() + emf.String()
	if strings.Contains(combined, compact) {
		t.Fatal("authorizer logs contained the token")
	}
	if strings.Contains(combined, "Bearer ") {
		t.Fatal("authorizer logs contained Authorization")
	}
}
