// Package crypto provides a common signing and verification interface over
// Ed25519 (RFC 8032) and ML-DSA-65 (NIST FIPS 204).
//
// Algorithms are never implemented in this package. Ed25519 is delegated to
// crypto/ed25519 from the Go standard library and ML-DSA-65 is delegated to
// github.com/cloudflare/circl/sign/mldsa/mldsa65.
package crypto

import "errors"

const (
	// AlgEd25519 is the compact-token identifier for Ed25519.
	AlgEd25519 = "ed25519"
	// AlgMLDSA65 is the compact-token identifier for ML-DSA-65.
	AlgMLDSA65 = "mldsa65"
)

// KeyPairSizes holds artifact sizes measured from generated key material
// (and the fixed signature length of the scheme).
type KeyPairSizes struct {
	PublicKey  int
	PrivateKey int
	Signature  int
}

// Signer signs messages with a pre-generated private key.
// Key generation is a separate operation; implementations must never generate
// a new key pair inside Sign.
type Signer interface {
	Algorithm() string
	PublicKeySize() int
	PrivateKeySize() int
	SignatureSize() int
	KeyPairSizes() KeyPairSizes
	Sign(message []byte) (signature []byte, err error)
	Verifier() Verifier
}

// Verifier verifies signatures with a pre-generated public key of a fixed
// algorithm. The algorithm of the verifier is never selected by the message.
type Verifier interface {
	Algorithm() string
	PublicKeySize() int
	SignatureSize() int
	Verify(message, signature []byte) error
}

// Generator produces a fresh in-memory key pair and returns a Signer bound to it.
type Generator func() (Signer, error)

var (
	ErrInvalidKey             = errors.New("crypto: invalid key")
	ErrEmptySignature         = errors.New("crypto: empty signature")
	ErrInvalidSignatureLength = errors.New("crypto: invalid signature length")
	ErrInvalidSignature       = errors.New("crypto: invalid signature")
)

// Generators returns the supported algorithms in a stable order.
func Generators() []struct {
	Algorithm string
	Generate  Generator
} {
	return []struct {
		Algorithm string
		Generate  Generator
	}{
		{Algorithm: AlgEd25519, Generate: func() (Signer, error) { return GenerateEd25519() }},
		{Algorithm: AlgMLDSA65, Generate: func() (Signer, error) { return GenerateMLDSA65() }},
	}
}
