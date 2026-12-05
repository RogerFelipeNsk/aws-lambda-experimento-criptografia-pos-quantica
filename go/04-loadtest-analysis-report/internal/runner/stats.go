package runner

import (
	"time"

	"loadtest-analysis-report/internal/stats"
)

// HTTPStats is client-side HTTP latency and size, never Lambda Duration.
type HTTPStats struct {
	Invocations       int           `json:"invocations"`
	Errors            int           `json:"errors"`
	ErrorRate         float64       `json:"error_rate"`
	LatencyMS         stats.Summary `json:"latency_ms"`
	ThroughputRPS     float64       `json:"throughput_rps"`
	MeanRequestBytes  float64       `json:"mean_request_bytes"`
	MeanResponseBytes float64       `json:"mean_response_bytes"`
	ElapsedMS         float64       `json:"elapsed_ms"`
	Status431         int           `json:"status_431"`
	Status403         int           `json:"status_403"`
}

func summarizeHTTP(samples []Sample, elapsed time.Duration) HTTPStats {
	out := HTTPStats{Invocations: len(samples), ElapsedMS: elapsed.Seconds() * 1000}
	if len(samples) == 0 {
		return out
	}
	lat := make([]float64, 0, len(samples))
	var reqSum, respSum float64
	for _, s := range samples {
		lat = append(lat, s.Latency.Seconds()*1000)
		reqSum += float64(s.RequestBytes)
		respSum += float64(s.ResponseBytes)
		if s.Err != "" || s.Status >= 400 || s.Status == 0 {
			out.Errors++
		}
		if s.Status == 431 {
			out.Status431++
		}
		if s.Status == 403 {
			out.Status403++
		}
	}
	out.ErrorRate = float64(out.Errors) / float64(len(samples))
	out.LatencyMS = stats.Summarize(lat)
	if elapsed > 0 {
		out.ThroughputRPS = float64(len(samples)) / elapsed.Seconds()
	}
	n := float64(len(samples))
	out.MeanRequestBytes = reqSum / n
	out.MeanResponseBytes = respSum / n
	return out
}
