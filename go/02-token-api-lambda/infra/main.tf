data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  memory_profiles = { for m in var.memory_profiles : tostring(m) => m }
  zip_path        = "${path.module}/../dist/lambda-token-api.zip"
  key_source      = var.enable_ssm_key_source ? "ssm" : "ephemeral"

  common_tags = {
    Project    = var.project_name
    Stage      = "go-02"
    Experiment = "pqc-lambda"
  }
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    sid     = "LambdaAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.project_name}-lambda-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.common_tags
}

data "aws_iam_policy" "lambda_basic_execution" {
  name = "AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "basic_logs" {
  role       = aws_iam_role.lambda.name
  policy_arn = data.aws_iam_policy.lambda_basic_execution.arn
}

data "aws_iam_policy_document" "ssm_read" {
  count = var.enable_ssm_key_source ? 1 : 0

  statement {
    sid     = "ReadEncryptedParameters"
    effect  = "Allow"
    actions = ["ssm:GetParameter"]
    resources = [
      "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_ed25519_private_key_param}",
      "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_mldsa65_private_key_param}",
    ]
  }

  statement {
    sid       = "DecryptViaSSM"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.aws_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "ssm_read" {
  count  = var.enable_ssm_key_source ? 1 : 0
  name   = "${var.project_name}-ssm-read"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.ssm_read[0].json
}

resource "aws_cloudwatch_log_group" "token_api" {
  for_each          = local.memory_profiles
  name              = "/aws/lambda/${var.project_name}-${each.key}mb"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_lambda_function" "token_api" {
  for_each = local.memory_profiles

  function_name    = "${var.project_name}-${each.key}mb"
  description      = "PQC token API (Ed25519 vs ML-DSA-65) — ${each.value} MB ARM64 experiment"
  role             = aws_iam_role.lambda.arn
  filename         = local.zip_path
  source_code_hash = filebase64sha256(local.zip_path)
  handler          = "bootstrap"
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  memory_size      = each.value
  timeout          = var.lambda_timeout_seconds

  environment {
    variables = merge(
      {
        KEY_SOURCE = local.key_source
      },
      var.enable_ssm_key_source ? {
        SSM_ED25519_PRIVATE_KEY_PARAM = var.ssm_ed25519_private_key_param
        SSM_MLDSA65_PRIVATE_KEY_PARAM = var.ssm_mldsa65_private_key_param
      } : {},
    )
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.token_api[each.key].name
  }

  tags = merge(local.common_tags, {
    MemoryMB = each.key
  })

  depends_on = [
    aws_iam_role_policy_attachment.basic_logs,
    aws_cloudwatch_log_group.token_api,
  ]
}

resource "aws_lambda_function_url" "token_api" {
  for_each = aws_lambda_function.token_api

  function_name      = each.value.function_name
  authorization_type = "NONE"
  invoke_mode        = "BUFFERED"
}

resource "aws_lambda_permission" "function_url" {
  for_each = aws_lambda_function.token_api

  statement_id           = "AllowPublicFunctionURLInvoke"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = each.value.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

# Since October 2025, new Function URLs also require lambda:InvokeFunction
# (https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html). The IAM
# condition lambda:InvokedViaFunctionUrl is only a first-class argument in
# hashicorp/aws >= 6.28.0; this stack stays on 5.x, so the extra statement
# uses principal "*" for the short-lived public experiment.
resource "aws_lambda_permission" "function_invoke" {
  for_each = aws_lambda_function.token_api

  statement_id  = "FunctionURLInvokeAllowPublicAccess"
  action        = "lambda:InvokeFunction"
  function_name = each.value.function_name
  principal     = "*"
}
