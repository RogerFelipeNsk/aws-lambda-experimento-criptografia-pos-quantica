data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_iam_policy" "lambda_basic_execution" {
  name = "AWSLambdaBasicExecutionRole"
}

locals {
  common_tags = {
    Project    = var.project_name
    Stage      = "go-03"
    Experiment = "pqc-lambda"
  }

  issuer_zip     = "${path.module}/../dist/lambda-issuer.zip"
  authorizer_zip = "${path.module}/../dist/lambda-authorizer.zip"
  api_zip        = "${path.module}/../dist/lambda-api.zip"

  authorizers = {
    ed25519 = {
      expected_algorithm = "ed25519"
      public_param       = var.ssm_ed25519_public_key_param
      route_prefix       = "ed25519"
    }
    mldsa65 = {
      expected_algorithm = "mldsa65"
      public_param       = var.ssm_mldsa65_public_key_param
      route_prefix       = "mldsa"
    }
  }

  ssm_private_arns = [
    "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_ed25519_private_key_param}",
    "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${var.ssm_mldsa65_private_key_param}",
  ]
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

resource "aws_iam_role" "issuer" {
  name               = "${var.project_name}-issuer-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.common_tags
}

resource "aws_iam_role" "authorizer" {
  for_each           = local.authorizers
  name               = "${var.project_name}-authorizer-${each.key}-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.common_tags
}

resource "aws_iam_role" "api" {
  name               = "${var.project_name}-api-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.common_tags
}

resource "aws_iam_role_policy_attachment" "issuer_logs" {
  role       = aws_iam_role.issuer.name
  policy_arn = data.aws_iam_policy.lambda_basic_execution.arn
}

resource "aws_iam_role_policy_attachment" "authorizer_logs" {
  for_each   = aws_iam_role.authorizer
  role       = each.value.name
  policy_arn = data.aws_iam_policy.lambda_basic_execution.arn
}

resource "aws_iam_role_policy_attachment" "api_logs" {
  role       = aws_iam_role.api.name
  policy_arn = data.aws_iam_policy.lambda_basic_execution.arn
}

data "aws_iam_policy_document" "issuer_ssm" {
  statement {
    sid       = "ReadPrivateKeys"
    effect    = "Allow"
    actions   = ["ssm:GetParameter"]
    resources = local.ssm_private_arns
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

resource "aws_iam_role_policy" "issuer_ssm" {
  name   = "${var.project_name}-issuer-ssm"
  role   = aws_iam_role.issuer.id
  policy = data.aws_iam_policy_document.issuer_ssm.json
}

data "aws_iam_policy_document" "authorizer_ssm" {
  for_each = local.authorizers
  statement {
    sid     = "ReadPublicKeyOnly"
    effect  = "Allow"
    actions = ["ssm:GetParameter"]
    resources = [
      "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${data.aws_caller_identity.current.account_id}:parameter${each.value.public_param}",
    ]
  }
}

resource "aws_iam_role_policy" "authorizer_ssm" {
  for_each = local.authorizers
  name     = "${var.project_name}-authorizer-${each.key}-ssm"
  role     = aws_iam_role.authorizer[each.key].id
  policy   = data.aws_iam_policy_document.authorizer_ssm[each.key].json
}

data "aws_iam_policy_document" "api_dynamodb" {
  statement {
    sid     = "RecordsReadWrite"
    effect  = "Allow"
    actions = ["dynamodb:PutItem", "dynamodb:GetItem"]
    resources = [
      aws_dynamodb_table.records.arn,
    ]
  }
}

resource "aws_iam_role_policy" "api_dynamodb" {
  name   = "${var.project_name}-api-dynamodb"
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.api_dynamodb.json
}

resource "aws_dynamodb_table" "records" {
  name         = "${var.project_name}-records"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_log_group" "issuer" {
  name              = "/aws/lambda/${var.project_name}-issuer"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_cloudwatch_log_group" "authorizer" {
  for_each          = local.authorizers
  name              = "/aws/lambda/${var.project_name}-authorizer-${each.key}"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${var.project_name}-api"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_lambda_function" "issuer" {
  function_name    = "${var.project_name}-issuer"
  role             = aws_iam_role.issuer.arn
  filename         = local.issuer_zip
  source_code_hash = filebase64sha256(local.issuer_zip)
  handler          = "bootstrap"
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  memory_size      = var.lambda_memory_mb
  timeout          = var.lambda_timeout_seconds

  environment {
    variables = {
      KEY_SOURCE                    = "ssm"
      SSM_ED25519_PRIVATE_KEY_PARAM = var.ssm_ed25519_private_key_param
      SSM_MLDSA65_PRIVATE_KEY_PARAM = var.ssm_mldsa65_private_key_param
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.issuer.name
  }

  tags = local.common_tags

  depends_on = [aws_iam_role_policy_attachment.issuer_logs]
}

resource "aws_lambda_function" "authorizer" {
  for_each = local.authorizers

  function_name    = "${var.project_name}-authorizer-${each.key}"
  role             = aws_iam_role.authorizer[each.key].arn
  filename         = local.authorizer_zip
  source_code_hash = filebase64sha256(local.authorizer_zip)
  handler          = "bootstrap"
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  memory_size      = var.lambda_memory_mb
  timeout          = var.lambda_timeout_seconds

  environment {
    variables = {
      KEY_SOURCE           = "ssm"
      EXPECTED_ALGORITHM   = each.value.expected_algorithm
      SSM_PUBLIC_KEY_PARAM = each.value.public_param
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.authorizer[each.key].name
  }

  tags = local.common_tags

  depends_on = [aws_iam_role_policy_attachment.authorizer_logs]
}

resource "aws_lambda_function" "api" {
  function_name    = "${var.project_name}-api"
  role             = aws_iam_role.api.arn
  filename         = local.api_zip
  source_code_hash = filebase64sha256(local.api_zip)
  handler          = "bootstrap"
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  memory_size      = var.lambda_memory_mb
  timeout          = var.lambda_timeout_seconds

  environment {
    variables = {
      TABLE_NAME = aws_dynamodb_table.records.name
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.api.name
  }

  tags = local.common_tags

  depends_on = [aws_iam_role_policy_attachment.api_logs]
}

resource "aws_apigatewayv2_api" "this" {
  name          = "${var.project_name}-http"
  protocol_type = "HTTP"
  tags          = local.common_tags
}

resource "aws_apigatewayv2_authorizer" "this" {
  for_each = local.authorizers

  api_id                            = aws_apigatewayv2_api.this.id
  authorizer_type                   = "REQUEST"
  authorizer_uri                    = aws_lambda_function.authorizer[each.key].invoke_arn
  identity_sources                  = ["$request.header.Authorization"]
  name                              = "${var.project_name}-${each.key}"
  authorizer_payload_format_version = "2.0"
  enable_simple_responses           = true
  authorizer_result_ttl_in_seconds  = var.authorizer_result_ttl_in_seconds
}

resource "aws_lambda_permission" "issuer_apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.issuer.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.this.execution_arn}/*/*"
}

resource "aws_lambda_permission" "api_apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.this.execution_arn}/*/*"
}

resource "aws_lambda_permission" "authorizer_apigw" {
  for_each = local.authorizers

  statement_id  = "AllowAPIGatewayInvokeAuthorizer"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.authorizer[each.key].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.this.execution_arn}/authorizers/${aws_apigatewayv2_authorizer.this[each.key].id}"
}

resource "aws_apigatewayv2_integration" "issuer" {
  api_id                 = aws_apigatewayv2_api.this.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.issuer.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = var.lambda_timeout_seconds * 1000
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.this.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0"
  timeout_milliseconds   = var.lambda_timeout_seconds * 1000
}

resource "aws_apigatewayv2_route" "issuer_ed25519" {
  api_id    = aws_apigatewayv2_api.this.id
  route_key = "POST /auth/ed25519/token"
  target    = "integrations/${aws_apigatewayv2_integration.issuer.id}"
}

resource "aws_apigatewayv2_route" "issuer_mldsa" {
  api_id    = aws_apigatewayv2_api.this.id
  route_key = "POST /auth/mldsa/token"
  target    = "integrations/${aws_apigatewayv2_integration.issuer.id}"
}

resource "aws_apigatewayv2_route" "records_post" {
  for_each = local.authorizers

  api_id             = aws_apigatewayv2_api.this.id
  route_key          = "POST /${each.value.route_prefix}/records"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.this[each.key].id
}

resource "aws_apigatewayv2_route" "records_get" {
  for_each = local.authorizers

  api_id             = aws_apigatewayv2_api.this.id
  route_key          = "GET /${each.value.route_prefix}/records/{id}"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "CUSTOM"
  authorizer_id      = aws_apigatewayv2_authorizer.this[each.key].id
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.this.id
  name        = "$default"
  auto_deploy = true
  tags        = local.common_tags
}
