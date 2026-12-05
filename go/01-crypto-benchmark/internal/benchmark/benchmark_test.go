package benchmark_test

import (
	"fmt"
	"testing"
	"time"

	"crypto-benchmark/internal/benchmark"
	pqcrypto "crypto-benchmark/internal/crypto"
	"crypto-benchmark/internal/token"
)

func BenchmarkKeyGen(b *testing.B) {
	for _, impl := range pqcrypto.Generators() {
		b.Run(impl.Algorithm, func(b *testing.B) {
			probe, err := impl.Generate()
			if err != nil {
				b.Fatal(err)
			}
			sizes := probe.KeyPairSizes()
			for b.Loop() {
				if _, err := impl.Generate(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(sizes.PublicKey), "pubkey_bytes")
			b.ReportMetric(float64(sizes.PrivateKey), "privkey_bytes")
			b.ReportMetric(float64(sizes.Signature), "sig_bytes")
		})
	}
}

func BenchmarkSign(b *testing.B) {
	for _, impl := range pqcrypto.Generators() {
		signer, err := impl.Generate()
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range benchmark.PayloadSizes {
			_, msg := benchmark.MustExactJSON(size)
			b.Run(fmt.Sprintf("%s/%dB", impl.Algorithm, size), func(b *testing.B) {
				b.SetBytes(int64(size))
				for b.Loop() {
					if _, err := signer.Sign(msg); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(signer.SignatureSize()), "sig_bytes")
				b.ReportMetric(float64(signer.PublicKeySize()), "pubkey_bytes")
				b.ReportMetric(float64(signer.PrivateKeySize()), "privkey_bytes")
			})
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, impl := range pqcrypto.Generators() {
		signer, err := impl.Generate()
		if err != nil {
			b.Fatal(err)
		}
		verifier := signer.Verifier()
		for _, size := range benchmark.PayloadSizes {
			_, msg := benchmark.MustExactJSON(size)
			sig, err := signer.Sign(msg)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s/%dB", impl.Algorithm, size), func(b *testing.B) {
				b.SetBytes(int64(size))
				for b.Loop() {
					if err := verifier.Verify(msg, sig); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(sig)), "sig_bytes")
				b.ReportMetric(float64(signer.PublicKeySize()), "pubkey_bytes")
			})
		}
	}
}

func BenchmarkTokenEncode(b *testing.B) {
	for _, impl := range pqcrypto.Generators() {
		signer, err := impl.Generate()
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range benchmark.PayloadSizes {
			payload, _ := benchmark.MustExactJSON(size)
			sample, err := token.Sign(signer, payload)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s/%dB", impl.Algorithm, size), func(b *testing.B) {
				for b.Loop() {
					if _, err := token.Sign(signer, payload); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(sample)), "token_bytes")
				b.ReportMetric(float64(signer.SignatureSize()), "sig_bytes")
				b.ReportMetric(float64(size), "payload_bytes")
			})
		}
	}
}

func BenchmarkTokenDecode(b *testing.B) {
	now := func() time.Time { return time.Unix(1796472000, 0) }
	for _, impl := range pqcrypto.Generators() {
		signer, err := impl.Generate()
		if err != nil {
			b.Fatal(err)
		}
		verifier := signer.Verifier()
		for _, size := range benchmark.PayloadSizes {
			payload, _ := benchmark.MustExactJSON(size)
			compact, err := token.Sign(signer, payload)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("%s/%dB", impl.Algorithm, size), func(b *testing.B) {
				for b.Loop() {
					if _, err := token.Verify(verifier, compact, now); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(len(compact)), "token_bytes")
				b.ReportMetric(float64(signer.SignatureSize()), "sig_bytes")
				b.ReportMetric(float64(size), "payload_bytes")
			})
		}
	}
}
