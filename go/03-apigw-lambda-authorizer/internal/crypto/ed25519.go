package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
)

// Ed25519Signer is an Ed25519 signer bound to a single pre-generated key pair.
type Ed25519Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	sizes KeyPairSizes
}

// Ed25519Verifier is an Ed25519 verifier bound to a single pre-generated public key.
type Ed25519Verifier struct {
	pub  ed25519.PublicKey
	size int
}

// GenerateEd25519 creates a new ephemeral Ed25519 key pair in memory.
func GenerateEd25519() (*Ed25519Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519 keygen: %w", err)
	}
	return newEd25519Signer(priv, pub)
}

// NewEd25519Signer injects a pre-generated Ed25519 private key.
func NewEd25519Signer(priv ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ed25519 private key size %d", ErrInvalidKey, len(priv))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ed25519 public key derived from private key is invalid", ErrInvalidKey)
	}
	return newEd25519Signer(priv, pub)
}

// NewEd25519Verifier injects a pre-generated Ed25519 public key.
func NewEd25519Verifier(pub ed25519.PublicKey) (*Ed25519Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ed25519 public key size %d", ErrInvalidKey, len(pub))
	}
	return &Ed25519Verifier{pub: bytes.Clone(pub), size: len(pub)}, nil
}

func newEd25519Signer(priv ed25519.PrivateKey, pub ed25519.PublicKey) (*Ed25519Signer, error) {
	priv = bytes.Clone(priv)
	pub = bytes.Clone(pub)
	return &Ed25519Signer{
		priv: priv,
		pub:  pub,
		sizes: KeyPairSizes{
			PublicKey:  len(pub),
			PrivateKey: len(priv),
			Signature:  ed25519.SignatureSize,
		},
	}, nil
}

func (s *Ed25519Signer) Algorithm() string          { return AlgEd25519 }
func (s *Ed25519Signer) PublicKeySize() int         { return s.sizes.PublicKey }
func (s *Ed25519Signer) PrivateKeySize() int        { return s.sizes.PrivateKey }
func (s *Ed25519Signer) SignatureSize() int         { return s.sizes.Signature }
func (s *Ed25519Signer) KeyPairSizes() KeyPairSizes { return s.sizes }

func (s *Ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, message), nil
}

func (s *Ed25519Signer) Verifier() Verifier {
	return &Ed25519Verifier{pub: s.pub, size: s.sizes.PublicKey}
}

// PublicKeyBytes returns a copy of the public key (for SSM String parameters / keygen).
func (s *Ed25519Signer) PublicKeyBytes() []byte { return bytes.Clone(s.pub) }

// PrivateKeyBytes returns a copy of the private key (keygen only; caller must clear).
func (s *Ed25519Signer) PrivateKeyBytes() []byte { return bytes.Clone(s.priv) }

// ParseEd25519Public reconstructs a verifier from packed public-key bytes.
func ParseEd25519Public(raw []byte) (*Ed25519Verifier, error) {
	return NewEd25519Verifier(raw)
}

func (v *Ed25519Verifier) Algorithm() string  { return AlgEd25519 }
func (v *Ed25519Verifier) PublicKeySize() int { return v.size }
func (v *Ed25519Verifier) SignatureSize() int { return ed25519.SignatureSize }

func (v *Ed25519Verifier) Verify(message, signature []byte) error {
	switch {
	case len(signature) == 0:
		return ErrEmptySignature
	case len(signature) != ed25519.SignatureSize:
		return ErrInvalidSignatureLength
	case !ed25519.Verify(v.pub, message, signature):
		return ErrInvalidSignature
	default:
		return nil
	}
}
