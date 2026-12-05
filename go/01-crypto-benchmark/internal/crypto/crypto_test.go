package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	pqcrypto "crypto-benchmark/internal/crypto"
)

func TestSignAndVerify(t *testing.T) {
	t.Parallel()
	msg := []byte("post-quantum experiment payload")
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != signer.SignatureSize() {
				t.Fatalf("signature length %d != reported %d", len(sig), signer.SignatureSize())
			}
			if err := signer.Verifier().Verify(msg, sig); err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
		})
	}
}

func TestTamperedPayload(t *testing.T) {
	t.Parallel()
	msg := []byte("integrity-check-message-0001")
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			tampered := flipByte(msg, 0)
			err = signer.Verifier().Verify(tampered, sig)
			if !errors.Is(err, pqcrypto.ErrInvalidSignature) {
				t.Fatalf("tampered payload: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestTamperedSignature(t *testing.T) {
	t.Parallel()
	msg := []byte("integrity-check-message-0002")
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			tampered := flipByte(sig, 0)
			err = signer.Verifier().Verify(msg, tampered)
			if !errors.Is(err, pqcrypto.ErrInvalidSignature) {
				t.Fatalf("tampered signature: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestWrongPublicKey(t *testing.T) {
	t.Parallel()
	msg := []byte("wrong-key-message")
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			a, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			b, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := a.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			err = b.Verifier().Verify(msg, sig)
			if !errors.Is(err, pqcrypto.ErrInvalidSignature) {
				t.Fatalf("wrong public key: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestEmptyAndTruncatedSignature(t *testing.T) {
	t.Parallel()
	msg := []byte("length-check")
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			v := signer.Verifier()
			if err := v.Verify(msg, nil); !errors.Is(err, pqcrypto.ErrEmptySignature) {
				t.Fatalf("nil signature: got %v, want ErrEmptySignature", err)
			}
			if err := v.Verify(msg, []byte{}); !errors.Is(err, pqcrypto.ErrEmptySignature) {
				t.Fatalf("empty signature: got %v, want ErrEmptySignature", err)
			}
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			truncated := sig[:len(sig)/2]
			if err := v.Verify(msg, truncated); !errors.Is(err, pqcrypto.ErrInvalidSignatureLength) {
				t.Fatalf("truncated signature: got %v, want ErrInvalidSignatureLength", err)
			}
		})
	}
}

func TestMeasuredKeyAndSignatureSizes(t *testing.T) {
	t.Parallel()
	msg := []byte("size-probe")
	want := map[string]pqcrypto.KeyPairSizes{
		pqcrypto.AlgEd25519: {PublicKey: ed25519.PublicKeySize, PrivateKey: ed25519.PrivateKeySize, Signature: ed25519.SignatureSize},
		pqcrypto.AlgMLDSA65: {PublicKey: 1952, PrivateKey: 4032, Signature: 3309},
	}
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			got := signer.KeyPairSizes()
			exp := want[impl.Algorithm]
			if got != exp {
				t.Fatalf("sizes: got %+v want %+v", got, exp)
			}
			sig, err := signer.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != got.Signature {
				t.Fatalf("actual signature %d != measured %d", len(sig), got.Signature)
			}
			if signer.Verifier().PublicKeySize() != got.PublicKey {
				t.Fatalf("verifier public key size diverged from signer")
			}
			if signer.Verifier().Algorithm() != signer.Algorithm() {
				t.Fatalf("verifier algorithm diverged from signer")
			}
		})
	}
}

func TestAlgorithmIsolation(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	if ed.Algorithm() == ml.Algorithm() {
		t.Fatal("algorithms must not share identifiers")
	}
	msg := []byte("isolation-message")
	edSig, err := ed.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	mlSig, err := ml.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(edSig, mlSig) {
		t.Fatal("signatures of different algorithms must not be equal")
	}
	if err := ml.Verifier().Verify(msg, edSig); err == nil {
		t.Fatal("ed25519 signature must not verify under mldsa65")
	}
	if err := ed.Verifier().Verify(msg, mlSig); err == nil {
		t.Fatal("mldsa65 signature must not verify under ed25519")
	}
	if ed.PublicKeySize() == ml.PublicKeySize() || ed.SignatureSize() == ml.SignatureSize() {
		t.Fatal("artifact sizes of different algorithms unexpectedly matched")
	}
}

func TestPreGeneratedKeyInjection(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pqcrypto.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := pqcrypto.NewEd25519Verifier(pub)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("injected-keys")
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := pqcrypto.NewEd25519Signer(priv[:8]); !errors.Is(err, pqcrypto.ErrInvalidKey) {
		t.Fatalf("short private key: got %v", err)
	}
}

func TestConcurrentSignVerify(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	msg := []byte("concurrent-sign-verify")
	const goroutines = 32
	const ops = 25
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			verifier := signer.Verifier()
			var failures atomic.Int64
			var wg sync.WaitGroup
			for range goroutines {
				wg.Go(func() {
					for range ops {
						select {
						case <-ctx.Done():
							return
						default:
						}
						sig, err := signer.Sign(msg)
						if err != nil {
							failures.Add(1)
							t.Errorf("sign: %v", err)
							return
						}
						if err := verifier.Verify(msg, sig); err != nil {
							failures.Add(1)
							t.Errorf("verify: %v", err)
							return
						}
					}
				})
			}
			wg.Wait()
			if failures.Load() != 0 {
				t.Fatalf("concurrent failures: %d", failures.Load())
			}
		})
	}
}

func flipByte(in []byte, i int) []byte {
	out := bytes.Clone(in)
	out[i] ^= 0x01
	return out
}
