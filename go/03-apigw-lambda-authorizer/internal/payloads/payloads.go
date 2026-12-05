package payloads

import (
	"encoding/json"
	"fmt"
	"strings"

	"apigw-authorizer/internal/token"
)

const (
	Size256B = 256
	Size1KB  = 1024
	Size4KB  = 4096
)

// Sizes is the controlled JSON payload sizes used for every algorithm.
var Sizes = []int{Size256B, Size1KB, Size4KB}

// ExactJSON returns canonical claims padded so JSON encoding is exactly size bytes.
func ExactJSON(size int) (token.Payload, []byte, error) {
	p := token.DefaultPayload()
	raw, err := json.Marshal(p)
	if err != nil {
		return p, nil, err
	}
	if len(raw) == size {
		return p, raw, nil
	}
	if len(raw) > size {
		return p, nil, fmt.Errorf("base payload is %d B, larger than target %d B", len(raw), size)
	}
	p.Pad = "A"
	withOne, err := json.Marshal(p)
	if err != nil {
		return p, nil, err
	}
	padLen := size - len(withOne) + 1
	if padLen < 1 {
		return p, nil, fmt.Errorf("cannot construct JSON of exactly %d B", size)
	}
	p.Pad = strings.Repeat("A", padLen)
	raw, err = json.Marshal(p)
	if err != nil {
		return p, nil, err
	}
	if len(raw) != size {
		return p, nil, fmt.Errorf("payload size mismatch: got %d want %d", len(raw), size)
	}
	return p, raw, nil
}

// MustExactJSON is ExactJSON and panics on construction failure.
func MustExactJSON(size int) (token.Payload, []byte) {
	p, raw, err := ExactJSON(size)
	if err != nil {
		panic(err)
	}
	return p, raw
}
