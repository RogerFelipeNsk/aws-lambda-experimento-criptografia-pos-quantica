// Package authz implements the HTTP API v2 REQUEST Lambda Authorizer (simple response).
// EXPECTED_ALGORITHM is fixed at construction; the token's <alg> never selects the verifier.
package authz

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/events"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/headersize"
	"apigw-authorizer/internal/observability"
	"apigw-authorizer/internal/token"
)

// Authorizer validates Authorization: Bearer <token> against a single verifier.
type Authorizer struct {
	verifier pqcrypto.Verifier
	log      *observability.Logger
	now      func() time.Time
}

// Options configures the authorizer. Verifier must already be loaded at startup.
type Options struct {
	Verifier pqcrypto.Verifier
	Log      *observability.Logger
	Now      func() time.Time
}

// New binds a single expected algorithm. Panics if verifier is missing.
func New(opts Options) *Authorizer {
	if opts.Verifier == nil {
		panic("authz: verifier is required at startup")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = observability.Discard()
	}
	return &Authorizer{verifier: opts.Verifier, log: opts.Log, now: opts.Now}
}

// Handle is the Lambda entrypoint for payload format 2.0 simple responses.
func (a *Authorizer) Handle(ctx context.Context, req events.APIGatewayV2CustomAuthorizerV2Request) (events.APIGatewayV2CustomAuthorizerSimpleResponse, error) {
	raw, compact, code := extractBearer(req)
	headerBytes := 0
	if raw != "" {
		headerBytes = len("Authorization") + len(": ") + len(raw)
	}
	if code != "" {
		a.emit(ctx, 0, 0, 0, 0, headerBytes, code)
		return deny(), nil
	}

	start := time.Now()
	claims, err := token.Verify(a.verifier, compact, a.now)
	durationUs := time.Since(start).Microseconds()
	parts, _ := token.Decode(compact)
	if err != nil {
		a.emit(ctx, durationUs, len(parts.PayloadJSON), len(parts.Signature), len(compact), headerBytes, classify(err))
		return deny(), nil
	}

	a.emit(ctx, durationUs, len(parts.PayloadJSON), len(parts.Signature), len(compact), headerBytes, "ok")
	return events.APIGatewayV2CustomAuthorizerSimpleResponse{
		IsAuthorized: true,
		Context: map[string]any{
			"sub":  claims.Sub,
			"role": claims.Role,
			"alg":  a.verifier.Algorithm(),
		},
	}, nil
}

func extractBearer(req events.APIGatewayV2CustomAuthorizerV2Request) (rawHeader, compact, code string) {
	rawHeader = headerCI(req.Headers, "authorization")
	if rawHeader == "" && len(req.IdentitySource) > 0 {
		rawHeader = req.IdentitySource[0]
	}
	if rawHeader == "" {
		return "", "", "missing_authorization"
	}
	compact, ok := strings.CutPrefix(rawHeader, headersize.BearerPrefix)
	if !ok || compact == "" {
		return rawHeader, "", "missing_bearer"
	}
	return rawHeader, compact, ""
}

func headerCI(headers map[string]string, name string) string {
	if headers == nil {
		return ""
	}
	if v, ok := headers[name]; ok {
		return v
	}
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func classify(err error) string {
	switch {
	case errors.Is(err, token.ErrInvalidFormat), errors.Is(err, token.ErrInvalidPayload):
		return "invalid_format"
	case errors.Is(err, token.ErrAlgorithmMismatch):
		return "algorithm_mismatch"
	case errors.Is(err, token.ErrExpired):
		return "token_expired"
	case errors.Is(err, token.ErrInvalidSignature):
		return "invalid_signature"
	default:
		return "internal_error"
	}
}

func deny() events.APIGatewayV2CustomAuthorizerSimpleResponse {
	return events.APIGatewayV2CustomAuthorizerSimpleResponse{IsAuthorized: false}
}

func (a *Authorizer) emit(ctx context.Context, durationUs int64, payloadBytes, signatureBytes, tokenBytes, headerBytes int, result string) {
	a.log.Emit(ctx, observability.Record{
		Algorithm:      a.verifier.Algorithm(),
		Operation:      observability.OpAuthorize,
		DurationUs:     durationUs,
		PayloadBytes:   payloadBytes,
		SignatureBytes: signatureBytes,
		TokenBytes:     tokenBytes,
		HeaderBytes:    headerBytes,
		Result:         result,
	})
}

// ExpectedAlgorithm is the verifier's fixed algorithm (never taken from the token).
func (a *Authorizer) ExpectedAlgorithm() string {
	return a.verifier.Algorithm()
}
