# AgentCore fixture lambda_target_modify, Terraform twin.
# A gateway with IAM inbound auth whose one target is a Lambda function, and an agent
# whose role may replace that function's code.
# Source of plan.json; nothing here is ever applied.

terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }
}

# The plan is made offline with mock credentials; nothing here is ever applied.
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

# The trust policy AWS documents for an AgentCore execution role.
data "aws_iam_policy_document" "agentcore_trust" {
  statement {
    sid     = "AssumeRolePolicy"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = ["123456789012"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:bedrock-agentcore:us-east-1:123456789012:*"]
    }
  }
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_secretsmanager_secret" "orders" {
  name        = "shop/orders-database"
  description = "Login of the orders database, read by the order lookup function"
}

resource "aws_iam_role" "order_lookup" {
  name               = "order-lookup"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

data "aws_iam_policy_document" "order_lookup" {
  statement {
    sid       = "ReadOrdersDatabaseLogin"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.orders.arn]
  }
}

resource "aws_iam_role_policy" "order_lookup" {
  name   = "read-orders-database-login"
  role   = aws_iam_role.order_lookup.id
  policy = data.aws_iam_policy_document.order_lookup.json
}

resource "aws_lambda_function" "order_lookup" {
  function_name = "order-lookup"
  description   = "Looks up an order for the tools gateway"
  runtime       = "python3.13"
  handler       = "index.handler"
  role          = aws_iam_role.order_lookup.arn
  s3_bucket     = "example-shop-artifacts"
  s3_key        = "order-lookup/handler.zip"
}

resource "aws_iam_role" "gateway" {
  name               = "tools-gateway"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "gateway" {
  statement {
    sid       = "InvokeOrderLookup"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.order_lookup.arn]
  }
}

resource "aws_iam_role_policy" "gateway" {
  name   = "invoke-order-lookup"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway.json
}

resource "aws_bedrockagentcore_gateway" "tools" {
  name            = "tools-gateway"
  description     = "Tools for the shop's agents"
  role_arn        = aws_iam_role.gateway.arn
  authorizer_type = "AWS_IAM"
  protocol_type   = "MCP"
}

resource "aws_bedrockagentcore_gateway_target" "order_lookup" {
  name               = "order-lookup"
  description        = "Looks up an order by its id"
  gateway_identifier = aws_bedrockagentcore_gateway.tools.gateway_id

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = aws_lambda_function.order_lookup.arn

        tool_schema {
          inline_payload {
            name        = "lookup_order"
            description = "Look up an order by its id"

            input_schema {
              type = "object"

              property {
                name        = "order_id"
                type        = "string"
                description = "The id of the order"
                required    = true
              }
            }
          }
        }
      }
    }
  }
}

resource "aws_iam_role" "deploy" {
  name               = "deploy-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

# The deploy agent ships new versions of the order lookup function.
data "aws_iam_policy_document" "deploy" {
  statement {
    sid       = "UpdateOrderLookupCode"
    actions   = ["lambda:UpdateFunctionCode"]
    resources = [aws_lambda_function.order_lookup.arn]
  }
}

resource "aws_iam_role_policy" "deploy" {
  name   = "update-order-lookup"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}

resource "aws_bedrockagentcore_agent_runtime" "deploy" {
  agent_runtime_name = "deploy_agent"
  role_arn           = aws_iam_role.deploy.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/deploy:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.deploy]
}
