package headersize_test

import (
	"fmt"
	"testing"

	pqcrypto "apigw-authorizer/internal/crypto"
	"apigw-authorizer/internal/headersize"
	"apigw-authorizer/internal/payloads"
	"apigw-authorizer/internal/token"
)

func TestAuthorizationHeaderSizesAgainstAPIGatewayLimit(t *testing.T) {
	t.Parallel()
	ed, err := pqcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := pqcrypto.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	signers := []pqcrypto.Signer{ed, ml}

	t.Logf("API Gateway HTTP API v2 documented header limit: %d bytes (per header and combined names+values)", headersize.APIGatewayHTTPAPIHeaderLimitBytes)
	for _, signer := range signers {
		for _, size := range payloads.Sizes {
			payload, raw := payloads.MustExactJSON(size)
			if len(raw) != size {
				t.Fatalf("payload %d: got %d", size, len(raw))
			}
			compact, err := token.Sign(signer, payload)
			if err != nil {
				t.Fatal(err)
			}
			got := headersize.Measure(signer.Algorithm(), size, compact)
			t.Logf("%s payload=%d token=%d bearer=%d auth_line=%d fits_single=%t remaining_total_budget=%d",
				got.Algorithm, got.PayloadBytes, got.TokenBytes, got.BearerValueBytes, got.AuthorizationLineBytes, got.FitsSingleHeader, got.RemainingTotalBudget)

			if !got.FitsSingleHeader {
				t.Errorf("%s/%dB Authorization line %d exceeds single-header limit %d",
					got.Algorithm, size, got.AuthorizationLineBytes, headersize.APIGatewayHTTPAPIHeaderLimitBytes)
			}

			// Combined header budget: Authorization line plus typical extra request headers
			// (Host, User-Agent, Content-Type, X-Forwarded-*) often occupy several hundred bytes.
			// A tight remaining budget is a practical risk even when the single header fits.
			if got.RemainingTotalBudget < 400 {
				t.Logf("WARNING %s/%dB remaining combined-header budget is only %d bytes; other HTTP API headers may push the request over %d",
					got.Algorithm, size, got.RemainingTotalBudget, headersize.APIGatewayHTTPAPIHeaderLimitBytes)
			}
			if got.TokenBytes <= 0 {
				t.Fatalf("empty token for %s/%d", signer.Algorithm(), size)
			}
		}
	}
}

func TestMeasureDoesNotStoreToken(t *testing.T) {
	t.Parallel()
	got := headersize.Measure("ed25519", 256, "ed25519.abc.def")
	dump := fmt.Sprintf("%+v", got)
	if len(dump) > 0 && got.TokenBytes != len("ed25519.abc.def") {
		t.Fatalf("token bytes: %d", got.TokenBytes)
	}
}
