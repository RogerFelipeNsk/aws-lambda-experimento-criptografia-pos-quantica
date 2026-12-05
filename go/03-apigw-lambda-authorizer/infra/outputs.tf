output "api_endpoint" {
  description = "HTTP API invoke URL. Do not commit the real value after apply."
  value       = aws_apigatewayv2_api.this.api_endpoint
}

output "function_names" {
  description = "Lambda function names."
  value = {
    issuer             = aws_lambda_function.issuer.function_name
    authorizer_ed25519 = aws_lambda_function.authorizer["ed25519"].function_name
    authorizer_mldsa65 = aws_lambda_function.authorizer["mldsa65"].function_name
    api                = aws_lambda_function.api.function_name
  }
}

output "dynamodb_table_name" {
  description = "Records table name."
  value       = aws_dynamodb_table.records.name
}

output "log_group_names" {
  description = "CloudWatch log groups."
  value = {
    issuer             = aws_cloudwatch_log_group.issuer.name
    authorizer_ed25519 = aws_cloudwatch_log_group.authorizer["ed25519"].name
    authorizer_mldsa65 = aws_cloudwatch_log_group.authorizer["mldsa65"].name
    api                = aws_cloudwatch_log_group.api.name
  }
}

output "ssm_parameter_names" {
  description = "SSM parameter names expected to exist (values are created out-of-band)."
  value = {
    ed25519_private = var.ssm_ed25519_private_key_param
    ed25519_public  = var.ssm_ed25519_public_key_param
    mldsa65_private = var.ssm_mldsa65_private_key_param
    mldsa65_public  = var.ssm_mldsa65_public_key_param
  }
}

output "authorizer_result_ttl_in_seconds" {
  description = "Authorizer cache TTL used by this stack."
  value       = var.authorizer_result_ttl_in_seconds
}
