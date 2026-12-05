package cloudwatch

import (
	"regexp"
	"strconv"
	"strings"
)

// ReportLine is one parsed Lambda REPORT log line.
// Times are milliseconds, matching CloudWatch's native units.
type ReportLine struct {
	RequestID        string
	DurationMS       float64
	BilledDurationMS float64
	MemorySizeMB     float64
	MaxMemoryUsedMB  float64
	InitDurationMS   float64
	HasInit          bool
	Timeout          bool
	Raw              string
}

var (
	reRequestID = regexp.MustCompile(`RequestId:\s*([0-9a-fA-F-]+)`)
	reBilled    = regexp.MustCompile(`Billed Duration:\s*([0-9.]+)\s*ms`)
	reDuration  = regexp.MustCompile(`(?:^|[\t ])Duration:\s*([0-9.]+)\s*ms`)
	reMemSize   = regexp.MustCompile(`Memory Size:\s*([0-9.]+)\s*MB`)
	reMaxMem    = regexp.MustCompile(`Max Memory Used:\s*([0-9.]+)\s*MB`)
	reInit      = regexp.MustCompile(`Init Duration:\s*([0-9.]+)\s*ms`)
)

// ParseReportLine extracts Duration, Billed Duration, Init Duration and Max Memory Used.
// It does not interpret client HTTP latency.
func ParseReportLine(line string) (ReportLine, bool) {
	line = strings.TrimSpace(line)
	if !strings.Contains(line, "REPORT") && !strings.Contains(line, "Duration:") {
		if strings.Contains(line, "Task timed out") {
			return ReportLine{Timeout: true, Raw: line}, true
		}
		return ReportLine{}, false
	}
	out := ReportLine{Raw: line, Timeout: strings.Contains(line, "Task timed out")}
	if m := reRequestID.FindStringSubmatch(line); len(m) == 2 {
		out.RequestID = m[1]
	}

	if m := reBilled.FindStringSubmatch(line); len(m) == 2 {
		out.BilledDurationMS = mustFloat(m[1])
	}
	stripped := reBilled.ReplaceAllString(line, "")
	stripped = reInit.ReplaceAllString(stripped, "")
	if m := reDuration.FindStringSubmatch(stripped); len(m) == 2 {
		out.DurationMS = mustFloat(m[1])
	}
	if m := reMemSize.FindStringSubmatch(line); len(m) == 2 {
		out.MemorySizeMB = mustFloat(m[1])
	}
	if m := reMaxMem.FindStringSubmatch(line); len(m) == 2 {
		out.MaxMemoryUsedMB = mustFloat(m[1])
	}
	if m := reInit.FindStringSubmatch(line); len(m) == 2 {
		out.InitDurationMS = mustFloat(m[1])
		out.HasInit = true
	}
	if out.DurationMS == 0 && out.BilledDurationMS == 0 && !out.Timeout {
		return ReportLine{}, false
	}
	return out, true
}

func mustFloat(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}
