package crypto

import (
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// MLDSA65Signer is an ML-DSA-65 signer bound to a single pre-generated key pair.
// Signatures are produced deterministically (FIPS 204 hedged/randomized flag
// set to false) so that timings are comparable with Ed25519, which is also
// deterministic.
type MLDSA65Signer struct {
	priv  *mldsa65.PrivateKey
	pub   *mldsa65.PublicKey
	sizes KeyPairSizes
}

// MLDSA65Verifier is an ML-DSA-65 verifier bound to a single pre-generated public key.
type MLDSA65Verifier struct {
	pub  *mldsa65.PublicKey
	size int
}

// GenerateMLDSA65 creates a new ephemeral ML-DSA-65 key pair in memory.
func GenerateMLDSA65() (*MLDSA65Signer, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mldsa65 keygen: %w", err)
	}
	return newMLDSA65Signer(priv, pub)
}

// NewMLDSA65Signer injects a pre-generated ML-DSA-65 private key.
func NewMLDSA65Signer(priv *mldsa65.PrivateKey) (*MLDSA65Signer, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: nil mldsa65 private key", ErrInvalidKey)
	}
	pub, ok := priv.Public().(*mldsa65.PublicKey)
	if !ok || pub == nil {
		return nil, fmt.Errorf("%w: mldsa65 public key derived from private key is invalid", ErrInvalidKey)
	}
	return newMLDSA65Signer(priv, pub)
}

// NewMLDSA65Verifier injects a pre-generated ML-DSA-65 public key.
func NewMLDSA65Verifier(pub *mldsa65.PublicKey) (*MLDSA65Verifier, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: nil mldsa65 public key", ErrInvalidKey)
	}
	pubBytes := pub.Bytes()
	n := len(pubBytes)
	return &MLDSA65Verifier{pub: pub, size: n}, nil
}

func newMLDSA65Signer(priv *mldsa65.PrivateKey, pub *mldsa65.PublicKey) (*MLDSA65Signer, error) {
	pubBytes := pub.Bytes()
	privBytes := priv.Bytes()
	sizes := KeyPairSizes{
		PublicKey:  len(pubBytes),
		PrivateKey: len(privBytes),
		Signature:  mldsa65.SignatureSize,
	}
	clear(privBytes)
	return &MLDSA65Signer{priv: priv, pub: pub, sizes: sizes}, nil
}

func (s *MLDSA65Signer) Algorithm() string          { return AlgMLDSA65 }
func (s *MLDSA65Signer) PublicKeySize() int         { return s.sizes.PublicKey }
func (s *MLDSA65Signer) PrivateKeySize() int        { return s.sizes.PrivateKey }
func (s *MLDSA65Signer) SignatureSize() int         { return s.sizes.Signature }
func (s *MLDSA65Signer) KeyPairSizes() KeyPairSizes { return s.sizes }

func (s *MLDSA65Signer) Sign(message []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(s.priv, message, nil, false, sig); err != nil {
		return nil, fmt.Errorf("mldsa65 sign: %w", err)
	}
	return sig, nil
}

func (s *MLDSA65Signer) Verifier() Verifier {
	return &MLDSA65Verifier{pub: s.pub, size: s.sizes.PublicKey}
}

// PublicKeyBytes returns a copy of the packed public key (for SSM String parameters / keygen).
func (s *MLDSA65Signer) PublicKeyBytes() []byte { return s.pub.Bytes() }

// PrivateKeyBytes returns a copy of the packed private key (keygen only; caller must clear).
func (s *MLDSA65Signer) PrivateKeyBytes() []byte { return s.priv.Bytes() }

// ParseMLDSA65Public reconstructs a verifier from packed public-key bytes.
func ParseMLDSA65Public(raw []byte) (*MLDSA65Verifier, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty mldsa65 public key", ErrInvalidKey)
	}
	pub := new(mldsa65.PublicKey)
	if err := pub.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("%w: mldsa65 public unmarshal: %v", ErrInvalidKey, err)
	}
	return NewMLDSA65Verifier(pub)
}

func (v *MLDSA65Verifier) Algorithm() string  { return AlgMLDSA65 }
func (v *MLDSA65Verifier) PublicKeySize() int { return v.size }
func (v *MLDSA65Verifier) SignatureSize() int { return mldsa65.SignatureSize }

func (v *MLDSA65Verifier) Verify(message, signature []byte) error {
	switch {
	case len(signature) == 0:
		return ErrEmptySignature
	case len(signature) != mldsa65.SignatureSize:
		return ErrInvalidSignatureLength
	case !mldsa65.Verify(v.pub, message, nil, signature):
		return ErrInvalidSignature
	default:
		return nil
	}
}
