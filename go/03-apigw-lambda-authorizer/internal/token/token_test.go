package token_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/token"
)

func TestSignVerifyValid(t *testing.T) {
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
			if strings.Count(compact, ".") != 2 {
				t.Fatalf("compact form must have exactly 3 parts, got %q", compact)
			}
			got, err := token.Verify(signer.Verifier(), compact, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Sub != "user-123" || got.Name != "Roger" || got.Role != "admin" {
				t.Fatalf("claims mismatch: %+v", got)
			}
		})
	}
}

func TestTamperedEncodedPayload(t *testing.T) {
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
			parts, err := token.Decode(compact)
			if err != nil {
				t.Fatal(err)
			}
			tamperedJSON := bytes.Clone(parts.PayloadJSON)
			tamperedJSON[0] ^= 0x01
			tampered := parts.Alg + "." + base64.RawURLEncoding.EncodeToString(tamperedJSON) + "." + base64.RawURLEncoding.EncodeToString(parts.Signature)
			_, err = token.Verify(signer.Verifier(), tampered, now)
			if !errors.Is(err, token.ErrInvalidSignature) {
				t.Fatalf("tampered payload: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestTamperedSignature(t *testing.T) {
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
			parts, err := token.Decode(compact)
			if err != nil {
				t.Fatal(err)
			}
			sig := bytes.Clone(parts.Signature)
			sig[0] ^= 0x01
			tampered := parts.Alg + "." + parts.PayloadEncoded + "." + base64.RawURLEncoding.EncodeToString(sig)
			_, err = token.Verify(signer.Verifier(), tampered, now)
			if !errors.Is(err, token.ErrInvalidSignature) {
				t.Fatalf("tampered signature: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestWrongPublicKey(t *testing.T) {
	t.Parallel()
	now := func() time.Time { return time.Unix(1796472000, 0) }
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
			compact, err := token.Sign(a, token.DefaultPayload())
			if err != nil {
				t.Fatal(err)
			}
			_, err = token.Verify(b.Verifier(), compact, now)
			if !errors.Is(err, token.ErrInvalidSignature) {
				t.Fatalf("wrong key: got %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestAlgorithmConfusion(t *testing.T) {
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

	t.Run("ed25519_token_to_mldsa65_verifier", func(t *testing.T) {
		t.Parallel()
		_, err := token.Verify(ml.Verifier(), edTok, now)
		if !errors.Is(err, token.ErrAlgorithmMismatch) {
			t.Fatalf("got %v, want ErrAlgorithmMismatch", err)
		}
	})
	t.Run("mldsa65_token_to_ed25519_verifier", func(t *testing.T) {
		t.Parallel()
		_, err := token.Verify(ed.Verifier(), mlTok, now)
		if !errors.Is(err, token.ErrAlgorithmMismatch) {
			t.Fatalf("got %v, want ErrAlgorithmMismatch", err)
		}
	})
	t.Run("swapped_header_ed25519", func(t *testing.T) {
		t.Parallel()
		swapped := swapAlg(t, edTok, pqcrypto.AlgMLDSA65)
		_, err := token.Verify(ed.Verifier(), swapped, now)
		if !errors.Is(err, token.ErrAlgorithmMismatch) {
			t.Fatalf("original verifier after header swap: got %v, want ErrAlgorithmMismatch", err)
		}
		_, err = token.Verify(ml.Verifier(), swapped, now)
		if !errors.Is(err, token.ErrInvalidSignature) {
			t.Fatalf("foreign verifier after header swap: got %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("swapped_header_mldsa65", func(t *testing.T) {
		t.Parallel()
		swapped := swapAlg(t, mlTok, pqcrypto.AlgEd25519)
		_, err := token.Verify(ml.Verifier(), swapped, now)
		if !errors.Is(err, token.ErrAlgorithmMismatch) {
			t.Fatalf("original verifier after header swap: got %v, want ErrAlgorithmMismatch", err)
		}
		_, err = token.Verify(ed.Verifier(), swapped, now)
		if !errors.Is(err, token.ErrInvalidSignature) {
			t.Fatalf("foreign verifier after header swap: got %v, want ErrInvalidSignature", err)
		}
	})
}

func TestExpiredToken(t *testing.T) {
	t.Parallel()
	payload := token.DefaultPayload()
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			compact, err := token.Sign(signer, payload)
			if err != nil {
				t.Fatal(err)
			}
			atExp := func() time.Time { return time.Unix(payload.Exp, 0) }
			_, err = token.Verify(signer.Verifier(), compact, atExp)
			if !errors.Is(err, token.ErrExpired) {
				t.Fatalf("now == exp: got %v, want ErrExpired", err)
			}
			afterExp := func() time.Time { return time.Unix(payload.Exp+1, 0) }
			_, err = token.Verify(signer.Verifier(), compact, afterExp)
			if !errors.Is(err, token.ErrExpired) {
				t.Fatalf("now > exp: got %v, want ErrExpired", err)
			}
			beforeExp := func() time.Time { return time.Unix(payload.Exp-1, 0) }
			if _, err := token.Verify(signer.Verifier(), compact, beforeExp); err != nil {
				t.Fatalf("now < exp should succeed: %v", err)
			}
		})
	}
}

func TestEmptyAndTruncatedSignature(t *testing.T) {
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
			parts, err := token.Decode(compact)
			if err != nil {
				t.Fatal(err)
			}

			empty := parts.Alg + "." + parts.PayloadEncoded + "."
			_, err = token.Verify(signer.Verifier(), empty, now)
			if !errors.Is(err, token.ErrInvalidSignature) {
				t.Fatalf("empty signature: got %v, want ErrInvalidSignature", err)
			}

			truncated := parts.Signature[:len(parts.Signature)/2]
			short := parts.Alg + "." + parts.PayloadEncoded + "." + base64.RawURLEncoding.EncodeToString(truncated)
			_, err = token.Verify(signer.Verifier(), short, now)
			if !errors.Is(err, token.ErrInvalidSignature) {
				t.Fatalf("truncated signature: got %v, want ErrInvalidSignature", err)
			}
			if !errors.Is(err, pqcrypto.ErrInvalidSignatureLength) {
				t.Fatalf("truncated signature should unwrap length error, got %v", err)
			}
		})
	}
}

func TestInvalidFormat(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Unix(1796472000, 0) }
	for _, compact := range []string{
		"",
		"onlyone",
		"a.b",
		"a.b.c.d",
		".payload.sig",
		"ed25519..sig",
	} {
		if _, err := token.Verify(ed.Verifier(), compact, now); !errors.Is(err, token.ErrInvalidFormat) {
			t.Fatalf("%q: got %v, want ErrInvalidFormat", compact, err)
		}
	}
}

func TestNotJWT(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"alg"`)) {
		t.Fatal("payload must not carry a JOSE alg claim")
	}
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	compact, err := token.Sign(ed, token.DefaultPayload())
	if err != nil {
		t.Fatal(err)
	}
	header := strings.Split(compact, ".")[0]
	if header != pqcrypto.AlgEd25519 {
		t.Fatalf("first part must be the algorithm identifier, got %q", header)
	}
}

func TestConcurrentTokenSignVerify(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	now := func() time.Time { return time.Unix(1796472000, 0) }
	const goroutines = 16
	for _, impl := range pqcrypto.Generators() {
		t.Run(impl.Algorithm, func(t *testing.T) {
			t.Parallel()
			signer, err := impl.Generate()
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for range goroutines {
				wg.Go(func() {
					select {
					case <-ctx.Done():
						return
					default:
					}
					compact, err := token.Sign(signer, token.DefaultPayload())
					if err != nil {
						t.Errorf("sign: %v", err)
						return
					}
					if _, err := token.Verify(signer.Verifier(), compact, now); err != nil {
						t.Errorf("verify: %v", err)
					}
				})
			}
			wg.Wait()
		})
	}
}

func swapAlg(t *testing.T, compact, newAlg string) string {
	t.Helper()
	alg, rest, ok := strings.Cut(compact, ".")
	if !ok || alg == "" {
		t.Fatalf("cannot swap alg of %q", compact)
	}
	return newAlg + "." + rest
}
