package benchmark

import (
	"math"
	"slices"
)

// Summary is a descriptive-statistics snapshot of a sample of durations in microseconds.
type Summary struct {
	N      int
	Mean   float64
	Median float64
	P95    float64
	StdDev float64
}

// Summarize converts nanosecond samples to microseconds and computes mean,
// median (p50), p95 (nearest-rank) and sample standard deviation.
func Summarize(nsSamples []float64) Summary {
	if len(nsSamples) == 0 {
		return Summary{}
	}
	us := make([]float64, len(nsSamples))
	for i, v := range nsSamples {
		us[i] = v / 1_000.0
	}
	sorted := slices.Clone(us)
	slices.Sort(sorted)
	return Summary{
		N:      len(sorted),
		Mean:   mean(sorted),
		Median: percentile(sorted, 50),
		P95:    percentile(sorted, 95),
		StdDev: stdDevSample(sorted),
	}
}

func mean(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	var sum float64
	for _, v := range samples {
		sum += v
	}
	return sum / float64(len(samples))
}

func percentile(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[n-1]
	}
	if p == 50 {
		mid := n / 2
		if n%2 == 0 {
			return (sorted[mid-1] + sorted[mid]) / 2
		}
		return sorted[mid]
	}
	idx := int(math.Ceil(p/100*float64(n))) - 1
	idx = max(0, min(n-1, idx))
	return sorted[idx]
}

func stdDevSample(samples []float64) float64 {
	if len(samples) < 2 {
		return 0
	}
	m := mean(samples)
	var sum float64
	for _, v := range samples {
		d := v - m
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(samples)-1))
}
