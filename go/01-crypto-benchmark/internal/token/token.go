// Package token implements an experimental compact token format used by this
// experiment. It is NOT JWT, JWS or JOSE and must not be described as compatible
// with those standards.
//
// Compact form (Base64URL without padding):
//
//	<alg>.<base64url_nopad(payload_json)>.<base64url_nopad(signature)>
//
// The signature covers "<alg>.<base64url_nopad(payload_json)>", cryptographically
// binding the declared algorithm to the payload. The verifier algorithm is
// chosen exclusively by the caller; the <alg> field is only compared against
// that fixed expectation (algorithm confusion is rejected before Verify).
package token

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	pqcrypto "crypto-benchmark/internal/crypto"
)

var b64 = base64.RawURLEncoding

var (
	ErrInvalidFormat     = errors.New("token: invalid format")
	ErrAlgorithmMismatch = errors.New("token: algorithm mismatch")
	ErrInvalidSignature  = errors.New("token: invalid signature")
	ErrExpired           = errors.New("token: expired")
	ErrInvalidPayload    = errors.New("token: invalid payload")
)

// Payload is the logical token body. Pad is used only to build exact-size
// JSON documents for controlled benchmarks and is omitted when empty.
type Payload struct {
	Sub  string `json:"sub"`
	Name string `json:"name"`
	Role string `json:"role"`
	IAT  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Pad  string `json:"pad,omitempty"`
}

// DefaultPayload returns the canonical logical claims used across this experiment.
func DefaultPayload() Payload {
	return Payload{
		Sub:  "user-123",
		Name: "Roger",
		Role: "admin",
		IAT:  1796472000,
		Exp:  1796475600,
	}
}

// Parts is the decoded compact token before cryptographic verification.
type Parts struct {
	Alg            string
	PayloadJSON    []byte
	Signature      []byte
	SigningInput   []byte
	PayloadEncoded string
}

// Encode builds the compact string from already-produced signature bytes.
func Encode(alg string, payload Payload, signature []byte) (string, error) {
	if alg == "" {
		return "", fmt.Errorf("%w: empty algorithm", ErrInvalidFormat)
	}
	if len(signature) == 0 {
		return "", pqcrypto.ErrEmptySignature
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	payloadB64 := b64.EncodeToString(raw)
	return alg + "." + payloadB64 + "." + b64.EncodeToString(signature), nil
}

// Decode parses the compact form without verifying the signature.
func Decode(compact string) (Parts, error) {
	if strings.Count(compact, ".") != 2 {
		return Parts{}, ErrInvalidFormat
	}
	alg, rest, ok := strings.Cut(compact, ".")
	if !ok || alg == "" {
		return Parts{}, ErrInvalidFormat
	}
	payloadB64, sigB64, ok := strings.Cut(rest, ".")
	if !ok || payloadB64 == "" {
		return Parts{}, ErrInvalidFormat
	}

	payloadJSON, err := b64.DecodeString(payloadB64)
	if err != nil {
		return Parts{}, errors.Join(ErrInvalidFormat, err)
	}
	sig, err := b64.DecodeString(sigB64)
	if err != nil {
		return Parts{}, errors.Join(ErrInvalidFormat, err)
	}

	signingInput := []byte(alg + "." + payloadB64)
	return Parts{
		Alg:            alg,
		PayloadJSON:    payloadJSON,
		Signature:      sig,
		SigningInput:   signingInput,
		PayloadEncoded: payloadB64,
	}, nil
}

// Sign marshals payload JSON, signs "<alg>.<base64url(payload)>" with the
// provided signer (whose algorithm is fixed) and returns the compact token.
func Sign(signer pqcrypto.Signer, payload Payload) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	alg := signer.Algorithm()
	payloadB64 := b64.EncodeToString(raw)
	signingInput := alg + "." + payloadB64
	sig, err := signer.Sign([]byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

// Verify checks structural form, rejects algorithm confusion against the
// caller-supplied verifier, verifies the signature and enforces exp using the
// injectable clock (time.Now when now is nil). A token is expired when
// now.Unix() >= exp.
func Verify(verifier pqcrypto.Verifier, compact string, now func() time.Time) (Payload, error) {
	parts, err := Decode(compact)
	if err != nil {
		return Payload{}, err
	}
	if parts.Alg != verifier.Algorithm() {
		return Payload{}, ErrAlgorithmMismatch
	}
	if err := verifier.Verify(parts.SigningInput, parts.Signature); err != nil {
		if errors.Is(err, pqcrypto.ErrEmptySignature) || errors.Is(err, pqcrypto.ErrInvalidSignatureLength) {
			return Payload{}, errors.Join(ErrInvalidSignature, err)
		}
		return Payload{}, errors.Join(ErrInvalidSignature, err)
	}

	var payload Payload
	if err := json.Unmarshal(parts.PayloadJSON, &payload); err != nil {
		return Payload{}, errors.Join(ErrInvalidPayload, err)
	}
	if payload.Exp == 0 {
		return Payload{}, ErrInvalidPayload
	}

	clock := now
	if clock == nil {
		clock = time.Now
	}
	if clock().Unix() >= payload.Exp {
		return Payload{}, ErrExpired
	}
	return payload, nil
}
