variable "aws_region" {
  description = "AWS region for the experiment (dedicated test account/profile)."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for API, Lambda, DynamoDB and IAM names."
  type        = string
  default     = "pqc-apigw"
}

variable "lambda_memory_mb" {
  description = "Memory for issuer, authorizer and API Lambdas (ARM64)."
  type        = number
  default     = 1024
}

variable "lambda_timeout_seconds" {
  description = "Lambda timeout in seconds."
  type        = number
  default     = 10
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 7
}

variable "authorizer_result_ttl_in_seconds" {
  description = "API Gateway authorizer cache TTL. Default 0 measures verification on every call."
  type        = number
  default     = 0
}

variable "ssm_ed25519_private_key_param" {
  description = "Existing SSM SecureString name for the Ed25519 private key. Created out-of-band by cmd/keygen. Never commit the value."
  type        = string
  default     = "/pqc/apigw/ed25519/private"
}

variable "ssm_ed25519_public_key_param" {
  description = "Existing SSM String name for the Ed25519 public key."
  type        = string
  default     = "/pqc/apigw/ed25519/public"
}

variable "ssm_mldsa65_private_key_param" {
  description = "Existing SSM SecureString name for the ML-DSA-65 private key."
  type        = string
  default     = "/pqc/apigw/mldsa65/private"
}

variable "ssm_mldsa65_public_key_param" {
  description = "Existing SSM String name for the ML-DSA-65 public key."
  type        = string
  default     = "/pqc/apigw/mldsa65/public"
}
