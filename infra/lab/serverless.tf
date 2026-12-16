# The serverless part of the lab: an HTTP API in front of orders-fn (P3), and a function URL for
# url-fn (P4). Lambda and API Gateway fall inside the always-free allowances at this volume.
#
# P3  weak: the route "GET /orders" needs no login, and orders-fn-role allows dynamodb:*.
#     hardened: the route requires a login token (a Cognito JWT), and the role only allows GetItem.
# P4  weak: the function URL needs no sign-in, and url-fn-role may read any secret.
#     hardened: the URL needs AWS credentials (AWS_IAM), and the role may read only db-creds.

data "archive_file" "orders_fn" {
  type        = "zip"
  source_file = "${path.module}/functions/orders_fn.py"
  output_path = "${path.module}/.build/orders_fn.zip"
}

data "archive_file" "url_fn" {
  type        = "zip"
  source_file = "${path.module}/functions/url_fn.py"
  output_path = "${path.module}/.build/url_fn.zip"
}

# ---------------------------------------------------------------------------
# orders-fn + the HTTP API
# ---------------------------------------------------------------------------
resource "aws_lambda_function" "orders" {
  function_name    = "orders-fn"
  role             = aws_iam_role.orders_fn.arn
  runtime          = "python3.12"
  handler          = "orders_fn.handler"
  filename         = data.archive_file.orders_fn.output_path
  source_code_hash = data.archive_file.orders_fn.output_base64sha256
  timeout          = 10
  memory_size      = 128

  environment {
    variables = { TABLE_NAME = aws_dynamodb_table.customers.name }
  }

  tags = local.p["P3"] ? { "pathtrace:planted" = "P3" } : {}
}

resource "aws_apigatewayv2_api" "orders" {
  name          = "orders"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "orders" {
  api_id                 = aws_apigatewayv2_api.orders.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.orders.invoke_arn
  payload_format_version = "2.0"
}

# The login system the hardened route checks tokens against. Only needed when P3 is off.
resource "aws_cognito_user_pool" "lab" {
  count = local.p["P3"] ? 0 : 1

  name = "pt-lab-users"
}

resource "aws_cognito_user_pool_client" "lab" {
  count = local.p["P3"] ? 0 : 1

  name                = "pt-lab-client"
  user_pool_id        = aws_cognito_user_pool.lab[0].id
  generate_secret     = false
  explicit_auth_flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  count = local.p["P3"] ? 0 : 1

  api_id           = aws_apigatewayv2_api.orders.id
  name             = "cognito-jwt"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]

  jwt_configuration {
    audience = [aws_cognito_user_pool_client.lab[0].id]
    issuer   = "https://cognito-idp.${var.region}.amazonaws.com/${aws_cognito_user_pool.lab[0].id}"
  }
}

resource "aws_apigatewayv2_route" "orders" {
  api_id    = aws_apigatewayv2_api.orders.id
  route_key = "GET /orders"
  target    = "integrations/${aws_apigatewayv2_integration.orders.id}"

  authorization_type = local.p["P3"] ? "NONE" : "JWT"
  authorizer_id      = local.p["P3"] ? null : aws_apigatewayv2_authorizer.jwt[0].id
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.orders.id
  name        = "$default"
  auto_deploy = true

  # A low ceiling, so a flood of requests to the open lab API cannot run up a bill.
  default_route_settings {
    throttling_rate_limit  = 5
    throttling_burst_limit = 10
  }
}

resource "aws_lambda_permission" "orders_from_api" {
  statement_id  = "AllowApiGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.orders.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.orders.execution_arn}/*/*"
}

# ---------------------------------------------------------------------------
# url-fn + the function URL
# ---------------------------------------------------------------------------
resource "aws_lambda_function" "url" {
  function_name    = "url-fn"
  role             = aws_iam_role.url_fn.arn
  runtime          = "python3.12"
  handler          = "url_fn.handler"
  filename         = data.archive_file.url_fn.output_path
  source_code_hash = data.archive_file.url_fn.output_base64sha256
  timeout          = 10
  memory_size      = 128

  tags = local.p["P4"] ? { "pathtrace:planted" = "P4" } : {}
}

resource "aws_lambda_function_url" "url" {
  function_name      = aws_lambda_function.url.function_name
  authorization_type = local.p["P4"] ? "NONE" : "AWS_IAM"
}

# For an open URL, Lambda needs a resource policy that lets anyone call it.
resource "aws_lambda_permission" "url_public" {
  count = local.p["P4"] ? 1 : 0

  statement_id           = "PublicUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.url.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_public_invoke" {
  count = local.p["P4"] ? 1 : 0

  statement_id             = "PublicUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.url.function_name
  principal                = "*"
  invoked_via_function_url = true
}
