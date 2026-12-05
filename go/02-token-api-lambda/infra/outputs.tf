output "function_names" {
  description = "Lambda function names keyed by memory profile (MB)."
  value       = { for k, v in aws_lambda_function.token_api : k => v.function_name }
}

output "function_urls" {
  description = "Lambda Function URLs keyed by memory profile. Do not commit these values; they are public during the experiment."
  value       = { for k, v in aws_lambda_function_url.token_api : k => v.function_url }
}

output "log_group_names" {
  description = "CloudWatch log groups keyed by memory profile."
  value       = { for k, v in aws_cloudwatch_log_group.token_api : k => v.name }
}

output "lambda_role_name" {
  description = "Shared IAM role name (no account identifiers in this output)."
  value       = aws_iam_role.lambda.name
}

output "key_source" {
  description = "KEY_SOURCE configured on the functions."
  value       = local.key_source
}
