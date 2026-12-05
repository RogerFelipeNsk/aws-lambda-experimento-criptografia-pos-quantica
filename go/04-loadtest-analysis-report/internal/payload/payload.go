// Package payload builds the same logical JSON documents used in stages 01–03
// so Ed25519 and ML-DSA-65 always sign identical content of 256 B, 1 KB or 4 KB.
package payload

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	Size256B = 256
	Size1KB  = 1024
	Size4KB  = 4096
)

// Sizes is the controlled JSON payload sizes used for every algorithm.
var Sizes = []int{Size256B, Size1KB, Size4KB}

// Claims is the canonical logical body. Pad is only used to hit an exact size.
type Claims struct {
	Sub  string `json:"sub"`
	Name string `json:"name"`
	Role string `json:"role"`
	IAT  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Pad  string `json:"pad,omitempty"`
}

// LiveTTL is how long load-test tokens remain valid after ExactJSON runs.
// The Etapa 01 canonical exp (1796475600) is in the past for a live AWS run.
const LiveTTL = 6 * time.Hour

// DefaultClaims matches go/01-crypto-benchmark logical fields (sub/name/role).
// ExactJSON overwrites iat/exp with wall-clock values so authorizers accept the token.
func DefaultClaims() Claims {
	return Claims{
		Sub:  "user-123",
		Name: "Roger",
		Role: "admin",
		IAT:  1796472000,
		Exp:  1796475600,
	}
}

// ExactJSON returns claims padded so json.Marshal is exactly size bytes.
// iat is time.Now().Unix() and exp is iat+LiveTTL so Ed25519 and ML-DSA-65
// still sign identical live JSON of 256 B, 1 KB or 4 KB.
func ExactJSON(size int) (Claims, []byte, error) {
	return exactJSON(size, time.Now())
}

func exactJSON(size int, now time.Time) (Claims, []byte, error) {
	p := DefaultClaims()
	p.IAT = now.Unix()
	p.Exp = now.Add(LiveTTL).Unix()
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
