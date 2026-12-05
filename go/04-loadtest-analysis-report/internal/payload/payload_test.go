package payload

import (
	"encoding/json"
	"testing"
	"time"
)

func TestExactJSONSizes(t *testing.T) {
	t.Parallel()
	for _, size := range Sizes {
		t.Run(itoa(size), func(t *testing.T) {
			t.Parallel()
			p, raw, err := ExactJSON(size)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) != size {
				t.Fatalf("got %d bytes, want %d", len(raw), size)
			}
			var round Claims
			if err := json.Unmarshal(raw, &round); err != nil {
				t.Fatal(err)
			}
			if round.Sub != "user-123" || round.Name != "Roger" || round.Role != "admin" {
				t.Fatalf("logical claims changed: %+v", p)
			}
			if round.Exp != round.IAT+int64(LiveTTL/time.Second) {
				t.Fatalf("exp-iat != LiveTTL: %+v", round)
			}
			if round.Exp <= time.Now().Unix() {
				t.Fatalf("exp is not in the future: %+v", round)
			}
		})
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
