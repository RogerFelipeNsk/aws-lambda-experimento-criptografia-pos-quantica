package cloudwatch

import (
	"encoding/json"
	"strings"
)

// EMFMetric is one CloudWatch Embedded Metric Format document emitted by
// the stage 02 (PQC/TokenAPI) or stage 03 (PQC/APIGW) loggers.
type EMFMetric struct {
	Algorithm  string `json:"algorithm"`
	Operation  string `json:"operation"`
	Result     string `json:"result"`
	DurationUs int64  `json:"duration_us"`
	Kind       string `json:"kind"` // crypto | dynamodb | other
}

type emfLine struct {
	AWS        json.RawMessage `json:"_aws"`
	Algorithm  string          `json:"algorithm"`
	Operation  string          `json:"operation"`
	Result     string          `json:"result"`
	DurationUs int64           `json:"duration_us"`
}

// ParseEMFLine decodes an EMF JSON object. Non-EMF lines return false.
func ParseEMFLine(line string) (EMFMetric, bool) {
	line = strings.TrimSpace(line)
	if !strings.Contains(line, `"_aws"`) {
		return EMFMetric{}, false
	}
	var doc emfLine
	if err := json.Unmarshal([]byte(line), &doc); err != nil {
		return EMFMetric{}, false
	}
	if doc.Operation == "" && doc.DurationUs == 0 {
		return EMFMetric{}, false
	}
	return EMFMetric{
		Algorithm:  doc.Algorithm,
		Operation:  doc.Operation,
		Result:     doc.Result,
		DurationUs: doc.DurationUs,
		Kind:       classifyOp(doc.Operation),
	}, true
}

func classifyOp(op string) string {
	switch strings.ToLower(op) {
	case "sign", "verify", "issue", "authorize":
		return "crypto"
	case "put", "get":
		return "dynamodb"
	default:
		return "other"
	}
}
