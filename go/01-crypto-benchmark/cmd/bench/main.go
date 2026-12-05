package main

import (
	"cmp"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"crypto-benchmark/internal/benchmark"
	pqcrypto "crypto-benchmark/internal/crypto"
	"crypto-benchmark/internal/token"
)

func main() {
	iterations := flag.Int("iterations", 200, "measured rounds per operation after warmup")
	warmup := flag.Int("warmup", 20, "unmeasured warmup rounds per operation")
	flag.Parse()
	if *iterations < 1 {
		fmt.Fprintln(os.Stderr, "iterations must be >= 1")
		os.Exit(2)
	}
	if *warmup < 0 {
		fmt.Fprintln(os.Stderr, "warmup must be >= 0")
		os.Exit(2)
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	env := collectEnv()

	ed25519Signer := sync.OnceValue(func() pqcrypto.Signer {
		s, err := pqcrypto.GenerateEd25519()
		must(log, err, pqcrypto.AlgEd25519, "keygen")
		return s
	})
	mldsaSigner := sync.OnceValue(func() pqcrypto.Signer {
		s, err := pqcrypto.GenerateMLDSA65()
		must(log, err, pqcrypto.AlgMLDSA65, "keygen")
		return s
	})

	signers := []struct {
		alg string
		get func() pqcrypto.Signer
		gen func() (pqcrypto.Signer, error)
	}{
		{pqcrypto.AlgEd25519, ed25519Signer, func() (pqcrypto.Signer, error) { return pqcrypto.GenerateEd25519() }},
		{pqcrypto.AlgMLDSA65, mldsaSigner, func() (pqcrypto.Signer, error) { return pqcrypto.GenerateMLDSA65() }},
	}

	report := make([]byte, 0, 4096)
	report = fmt.Appendf(report, "# Local cryptographic benchmark\n\n")
	report = fmt.Appendf(report, "Format is an **experimental compact token**, not JWT/JWS.\n\n")
	report = fmt.Appendf(report, "## Environment\n\n")
	report = fmt.Appendf(report, "- Go: `%s`\n", env.GoVersion)
	report = fmt.Appendf(report, "- OS/Arch: `%s/%s`\n", env.GOOS, env.GOARCH)
	report = fmt.Appendf(report, "- CPU: %s (%d logical)\n", cmp.Or(env.CPU, "unknown"), env.NumCPU)
	report = fmt.Appendf(report, "- circl: `%s`\n", env.CirclVersion)
	report = fmt.Appendf(report, "- ML-DSA-65 signing mode: deterministic (`SignTo` randomized=false)\n\n")

	report = fmt.Appendf(report, "## Artifact sizes (bytes, measured from generated keys and signatures)\n\n")
	report = fmt.Appendf(report, "| Algorithm | Public key | Private key | Signature | Token 256 B | Token 1 KB | Token 4 KB |\n")
	report = fmt.Appendf(report, "|---|---:|---:|---:|---:|---:|---:|\n")

	type sizeRow struct {
		alg                  string
		pub, priv, sig       int
		tok256, tok1k, tok4k int
	}
	var sizeRows []sizeRow
	for _, s := range signers {
		signer := s.get()
		sizes := signer.KeyPairSizes()
		tokenSizes := make([]int, 0, len(benchmark.PayloadSizes))
		for _, psz := range benchmark.PayloadSizes {
			payload, _ := benchmark.MustExactJSON(psz)
			compact, err := token.Sign(signer, payload)
			must(log, err, s.alg, "token_sign")
			tokenSizes = append(tokenSizes, len(compact))
		}
		row := sizeRow{s.alg, sizes.PublicKey, sizes.PrivateKey, sizes.Signature, tokenSizes[0], tokenSizes[1], tokenSizes[2]}
		sizeRows = append(sizeRows, row)
		report = fmt.Appendf(report, "| %s | %d | %d | %d | %d | %d | %d |\n",
			row.alg, row.pub, row.priv, row.sig, row.tok256, row.tok1k, row.tok4k)
	}

	report = fmt.Appendf(report, "\n## Operation timings (microseconds)\n\n")
	report = fmt.Appendf(report, "_warmup=%d iterations=%d; sample stddev (n-1); GC before warmup and before measured loop_\n\n", *warmup, *iterations)
	report = fmt.Appendf(report, "| Algorithm | Operation | Payload | Mean | Median (p50) | p95 | StdDev |\n")
	report = fmt.Appendf(report, "|---|---|---:|---:|---:|---:|---:|\n")

	now := func() time.Time { return time.Unix(1796472000, 0) }
	for _, s := range signers {
		signer := s.get()
		report = appendRow(report, s.alg, "KeyGen", 0, measure(*warmup, *iterations, func() {
			if _, err := s.gen(); err != nil {
				must(log, err, s.alg, "keygen")
			}
		}))

		for _, psz := range benchmark.PayloadSizes {
			payload, msg := benchmark.MustExactJSON(psz)
			report = appendRow(report, s.alg, "Sign", psz, measure(*warmup, *iterations, func() {
				if _, err := signer.Sign(msg); err != nil {
					must(log, err, s.alg, "sign")
				}
			}))
			sig, err := signer.Sign(msg)
			must(log, err, s.alg, "sign")
			verifier := signer.Verifier()
			report = appendRow(report, s.alg, "Verify", psz, measure(*warmup, *iterations, func() {
				if err := verifier.Verify(msg, sig); err != nil {
					must(log, err, s.alg, "verify")
				}
			}))
			report = appendRow(report, s.alg, "TokenEncode", psz, measure(*warmup, *iterations, func() {
				if _, err := token.Sign(signer, payload); err != nil {
					must(log, err, s.alg, "token_encode")
				}
			}))
			compact, err := token.Sign(signer, payload)
			must(log, err, s.alg, "token_encode")
			report = appendRow(report, s.alg, "TokenDecode", psz, measure(*warmup, *iterations, func() {
				if _, err := token.Verify(verifier, compact, now); err != nil {
					must(log, err, s.alg, "token_decode")
				}
			}))
		}
	}

	if _, err := os.Stdout.Write(report); err != nil {
		log.Error("write_report_failed", slog.String("err", err.Error()))
		os.Exit(1)
	}

	for _, row := range sizeRows {
		log.Info("artifact_sizes",
			slog.String("algorithm", row.alg),
			slog.Int("pubkey_bytes", row.pub),
			slog.Int("privkey_bytes", row.priv),
			slog.Int("sig_bytes", row.sig),
			slog.Int("token_256b", row.tok256),
			slog.Int("token_1kb", row.tok1k),
			slog.Int("token_4kb", row.tok4k),
		)
	}
}

func measure(warmup, iterations int, op func()) benchmark.Summary {
	runtime.GC()
	for range warmup {
		op()
	}
	runtime.GC()
	samples := make([]float64, 0, iterations)
	for range iterations {
		start := time.Now()
		op()
		samples = append(samples, float64(time.Since(start).Nanoseconds()))
	}
	return benchmark.Summarize(samples)
}

func appendRow(dst []byte, alg, op string, payload int, s benchmark.Summary) []byte {
	payloadCol := "-"
	if payload > 0 {
		payloadCol = fmt.Sprintf("%d", payload)
	}
	return fmt.Appendf(dst, "| %s | %s | %s | %.3f | %.3f | %.3f | %.3f |\n",
		alg, op, payloadCol, s.Mean, s.Median, s.P95, s.StdDev)
}

func must(log *slog.Logger, err error, alg, op string) {
	if err == nil {
		return
	}
	log.Error("operation_failed", slog.String("algorithm", alg), slog.String("operation", op), slog.String("err", err.Error()))
	os.Exit(1)
}

type envInfo struct {
	GoVersion    string
	GOOS         string
	GOARCH       string
	NumCPU       int
	CPU          string
	CirclVersion string
}

func collectEnv() envInfo {
	return envInfo{
		GoVersion:    runtime.Version(),
		GOOS:         runtime.GOOS,
		GOARCH:       runtime.GOARCH,
		NumCPU:       runtime.NumCPU(),
		CPU:          cpuModel(),
		CirclVersion: moduleVersion("github.com/cloudflare/circl"),
	}
}

func cpuModel() string {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "linux":
		raw, err := os.ReadFile("/proc/cpuinfo")
		if err != nil {
			return ""
		}
		for line := range strings.SplitSeq(string(raw), "\n") {
			after, ok := strings.CutPrefix(line, "model name")
			if !ok {
				continue
			}
			_, model, found := strings.Cut(after, ":")
			if found {
				return strings.TrimSpace(model)
			}
		}
	}
	return ""
}

func moduleVersion(path string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, d := range info.Deps {
		if d.Path == path {
			return d.Version
		}
	}
	return "unknown"
}
