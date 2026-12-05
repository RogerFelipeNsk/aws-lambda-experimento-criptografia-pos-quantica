package config

import (
	"context"
	"fmt"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

// Standard SSM parameters cap values at 4096 characters. ML-DSA-65 private
// keys packed as Base64 exceed that, so those writes use the Advanced tier
// (8 KiB). See AWS Parameter Store quotas.
const ssmStandardValueLimit = 4096

// SSMStore loads parameters. Decrypt is used only for SecureString private keys.
// Parameter values are never logged.
type SSMStore struct {
	client *ssm.Client
}

// NewSSMStore builds an SSM client from the default AWS credential chain.
func NewSSMStore(ctx context.Context, region string) (*SSMStore, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("config: aws config: %w", err)
	}
	return &SSMStore{client: ssm.NewFromConfig(awsCfg)}, nil
}

// Get fetches a parameter. decrypt=true sets WithDecryption for SecureString private keys.
func (s *SSMStore) Get(ctx context.Context, name string, decrypt bool) (string, error) {
	if s == nil || s.client == nil {
		return "", fmt.Errorf("config: ssm client is nil")
	}
	out, err := s.client.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           new(name),
		WithDecryption: new(decrypt),
	})
	if err != nil {
		return "", fmt.Errorf("ssm GetParameter %q: %w", name, err)
	}
	if out.Parameter == nil || out.Parameter.Value == nil {
		return "", fmt.Errorf("ssm parameter %q has no value", name)
	}
	return *out.Parameter.Value, nil
}

// Put writes a parameter. Private keys must use SecureString. Values are never logged.
func (s *SSMStore) Put(ctx context.Context, name, value string, secure, overwrite bool) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("config: ssm client is nil")
	}
	typ := types.ParameterTypeString
	if secure {
		typ = types.ParameterTypeSecureString
	}
	_, err := s.client.PutParameter(ctx, &ssm.PutParameterInput{
		Name:      new(name),
		Value:     new(value),
		Type:      typ,
		Overwrite: new(overwrite),
		Tier:      parameterTier(value),
	})
	if err != nil {
		return fmt.Errorf("ssm PutParameter %q: %w", name, err)
	}
	return nil
}

func parameterTier(value string) types.ParameterTier {
	if len(value) > ssmStandardValueLimit {
		return types.ParameterTierAdvanced
	}
	return types.ParameterTierStandard
}
