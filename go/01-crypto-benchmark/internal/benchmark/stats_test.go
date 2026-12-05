package benchmark

import (
	"math"
	"testing"
)

func TestExactJSONSizes(t *testing.T) {
	t.Parallel()
	for _, size := range PayloadSizes {
		t.Run(itoa(size), func(t *testing.T) {
			t.Parallel()
			p, raw, err := ExactJSON(size)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != size {
				t.Fatalf("got %d bytes, want %d", len(raw), size)
			}
			if p.Sub != "user-123" || p.Name != "Roger" || p.Role != "admin" {
				t.Fatalf("logical claims changed: %+v", p)
			}
			if p.IAT != 1796472000 || p.Exp != 1796475600 {
				t.Fatalf("timestamps changed: %+v", p)
			}
		})
	}
}

func TestSummarize(t *testing.T) {
	t.Parallel()
	// 1000, 2000, 3000, 4000, 5000 nanoseconds -> 1,2,3,4,5 microseconds.
	s := Summarize([]float64{1000, 2000, 3000, 4000, 5000})
	if s.N != 5 {
		t.Fatalf("N=%d", s.N)
	}
	if math.Abs(s.Mean-3) > 1e-9 {
		t.Fatalf("mean=%v", s.Mean)
	}
	if math.Abs(s.Median-3) > 1e-9 {
		t.Fatalf("median=%v", s.Median)
	}
	if s.P95 < 5 {
		t.Fatalf("p95=%v, want last sample for n=5", s.P95)
	}
	if s.StdDev <= 0 {
		t.Fatalf("stddev=%v", s.StdDev)
	}
}

func TestSummarizeEmpty(t *testing.T) {
	t.Parallel()
	s := Summarize(nil)
	if s != (Summary{}) {
		t.Fatalf("empty summary: %+v", s)
	}
}

func itoa(n int) string {
	switch n {
	case Size256B:
		return "256B"
	case Size1KB:
		return "1KB"
	case Size4KB:
		return "4KB"
	default:
		return "other"
	}
}
