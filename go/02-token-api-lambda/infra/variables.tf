variable "aws_region" {
  description = "AWS region for the experiment (use a dedicated test account/profile)."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for Lambda, IAM and log group names. Must be unique in the account/region."
  type        = string
  default     = "pqc-token-api"
}

variable "memory_profiles" {
  description = "Lambda memory sizes in MB. The same binary is deployed once per profile."
  type        = list(number)
  default     = [512, 1024, 2048]

  validation {
    condition     = length(var.memory_profiles) > 0
    error_message = "At least one memory profile is required."
  }
}

variable "lambda_timeout_seconds" {
  description = "Lambda timeout. Crypto operations are sub-second; extra headroom covers cold start."
  type        = number
  default     = 10
}

variable "log_retention_days" {
  description = "CloudWatch log retention. Keep short to control cost."
  type        = number
  default     = 7
}

variable "enable_ssm_key_source" {
  description = "If true, Lambdas load keys from SSM Parameter Store (KEY_SOURCE=ssm). Default ephemeral in-memory keys."
  type        = bool
  default     = false
}

variable "ssm_ed25519_private_key_param" {
  description = "SSM parameter name for the Ed25519 private key (Base64). Create out-of-band; never commit the value."
  type        = string
  default     = "/pqc/token-api/ed25519/private"
}

variable "ssm_mldsa65_private_key_param" {
  description = "SSM parameter name for the ML-DSA-65 private key (Base64). Create out-of-band; never commit the value."
  type        = string
  default     = "/pqc/token-api/mldsa65/private"
}
