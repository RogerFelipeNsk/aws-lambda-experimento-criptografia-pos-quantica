package config

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

func TestParameterTier(t *testing.T) {
	t.Parallel()
	if got := parameterTier("ok"); got != types.ParameterTierStandard {
		t.Fatalf("short value: got %s want %s", got, types.ParameterTierStandard)
	}
	if got := parameterTier(strings.Repeat("A", ssmStandardValueLimit)); got != types.ParameterTierStandard {
		t.Fatalf("exactly 4096: got %s want %s", got, types.ParameterTierStandard)
	}
	if got := parameterTier(strings.Repeat("A", ssmStandardValueLimit+1)); got != types.ParameterTierAdvanced {
		t.Fatalf("4097 chars: got %s want %s", got, types.ParameterTierAdvanced)
	}
}
