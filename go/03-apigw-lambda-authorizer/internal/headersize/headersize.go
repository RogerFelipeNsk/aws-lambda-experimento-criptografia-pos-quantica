// Package headersize measures Authorization header size against API Gateway HTTP API v2 limits.
package headersize

const (
	// APIGatewayHTTPAPIHeaderLimitBytes is the documented AWS HTTP API v2 limit
	// for a single header and for the combined size of all header names and values.
	APIGatewayHTTPAPIHeaderLimitBytes = 10240
	BearerPrefix                      = "Bearer "
	headerName                        = "Authorization"
)

// Sizes holds measured sizes for one compact token. It never stores the token itself.
type Sizes struct {
	Algorithm              string
	PayloadBytes           int
	TokenBytes             int
	BearerValueBytes       int
	AuthorizationLineBytes int
	FitsSingleHeader       bool
	RemainingTotalBudget   int
}

// Measure returns sizes for Authorization: Bearer <token> versus the 10 KiB HTTP API limit.
func Measure(alg string, payloadBytes int, compact string) Sizes {
	tokenBytes := len(compact)
	bearer := len(BearerPrefix) + tokenBytes
	line := len(headerName) + len(": ") + bearer
	remaining := APIGatewayHTTPAPIHeaderLimitBytes - line
	return Sizes{
		Algorithm:              alg,
		PayloadBytes:           payloadBytes,
		TokenBytes:             tokenBytes,
		BearerValueBytes:       bearer,
		AuthorizationLineBytes: line,
		FitsSingleHeader:       line <= APIGatewayHTTPAPIHeaderLimitBytes,
		RemainingTotalBudget:   remaining,
	}
}
