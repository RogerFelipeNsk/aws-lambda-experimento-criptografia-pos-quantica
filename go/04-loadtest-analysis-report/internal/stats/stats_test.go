package stats

import (
	"math"
	"testing"
)

func TestSummarizeEmpty(t *testing.T) {
	t.Parallel()
	if got := Summarize(nil); got != (Summary{}) {
		t.Fatalf("empty: %+v", got)
	}
}

func TestSummarizeOdd(t *testing.T) {
	t.Parallel()
	// 1,2,3,4,5
	s := Summarize([]float64{5, 1, 3, 2, 4})
	if s.N != 5 {
		t.Fatalf("N=%d", s.N)
	}
	if math.Abs(s.Mean-3) > 1e-12 {
		t.Fatalf("mean=%v", s.Mean)
	}
	if math.Abs(s.P50-3) > 1e-12 {
		t.Fatalf("p50=%v", s.P50)
	}
	if math.Abs(s.P95-5) > 1e-12 {
		t.Fatalf("p95=%v want last sample (nearest-rank)", s.P95)
	}
	if math.Abs(s.P99-5) > 1e-12 {
		t.Fatalf("p99=%v", s.P99)
	}
	if s.StdDev <= 0 {
		t.Fatalf("stddev=%v", s.StdDev)
	}
}

func TestSummarizeEvenMedian(t *testing.T) {
	t.Parallel()
	s := Summarize([]float64{1, 2, 3, 4})
	if math.Abs(s.P50-2.5) > 1e-12 {
		t.Fatalf("p50=%v want 2.5", s.P50)
	}
}

func TestSummarizeSingle(t *testing.T) {
	t.Parallel()
	s := Summarize([]float64{7})
	if s != (Summary{N: 1, Mean: 7, P50: 7, P95: 7, P99: 7, StdDev: 0}) {
		t.Fatalf("%+v", s)
	}
}

func TestSummarizeStdDevSample(t *testing.T) {
	t.Parallel()
	s := Summarize([]float64{1, 2, 3})
	if math.Abs(s.StdDev-1) > 1e-12 {
		t.Fatalf("stddev=%v want 1 (sample, n-1)", s.StdDev)
	}
}

func TestPercentileP99Large(t *testing.T) {
	t.Parallel()
	samples := make([]float64, 100)
	for i := range 100 {
		samples[i] = float64(i + 1)
	}
	s := Summarize(samples)
	if math.Abs(s.P50-50.5) > 1e-12 {
		t.Fatalf("p50=%v", s.P50)
	}
	if math.Abs(s.P95-95) > 1e-12 {
		t.Fatalf("p95=%v want 95 (ceil(0.95*100)-1 -> index 94 -> value 95)", s.P95)
	}
	if math.Abs(s.P99-99) > 1e-12 {
		t.Fatalf("p99=%v want 99", s.P99)
	}
}
