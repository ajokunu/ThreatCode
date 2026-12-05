# AgentCore fixture hardened_gateway, Terraform twin.
# The gateway of anonymous_gateway with a JWT authorizer with audience and client
# restrictions, a policy engine in ENFORCE with one narrow permit, and a customer
# managed key. The target and its credentials are unchanged.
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

resource "aws_kms_key" "gateway" {
  description         = "Encrypts the tools gateway and its policy engine"
  enable_key_rotation = true
}

resource "aws_iam_role" "gateway" {
  name               = "tools-gateway"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

# The partner's MCP server sits behind an API with IAM authorization in the partner's account.
data "aws_iam_policy_document" "gateway" {
  statement {
    sid       = "InvokePartnerApi"
    actions   = ["execute-api:Invoke"]
    resources = ["arn:aws:execute-api:us-east-1:111122223333:a1b2c3d4e5/prod/POST/mcp"]
  }
}

resource "aws_iam_role_policy" "gateway" {
  name   = "call-partner-tools"
  role   = aws_iam_role.gateway.id
  policy = data.aws_iam_policy_document.gateway.json
}

resource "aws_bedrockagentcore_policy_engine" "tools" {
  name               = "tools_policy_engine"
  description        = "Decides every tool call of the tools gateway"
  encryption_key_arn = aws_kms_key.gateway.arn
}

resource "aws_bedrockagentcore_gateway" "tools" {
  name            = "tools-gateway"
  description     = "Tools for the shop's agents"
  role_arn        = aws_iam_role.gateway.arn
  authorizer_type = "CUSTOM_JWT"
  protocol_type   = "MCP"
  kms_key_arn     = aws_kms_key.gateway.arn

  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url    = "https://login.example.com/.well-known/openid-configuration"
      allowed_audience = ["tools-gateway"]
      allowed_clients  = ["shop-agents"]
    }
  }

  policy_engine_configuration {
    arn  = aws_bedrockagentcore_policy_engine.tools.policy_engine_arn
    mode = "ENFORCE"
  }
}

resource "aws_bedrockagentcore_gateway_target" "partner_tools" {
  name               = "partner-tools"
  description        = "Order tools that a partner hosts as an MCP server"
  gateway_identifier = aws_bedrockagentcore_gateway.tools.gateway_id

  credential_provider_configuration {
    gateway_iam_role {
      service = "execute-api"
      region  = "us-east-1"
    }
  }

  target_configuration {
    mcp {
      mcp_server {
        endpoint = "https://mcp.partner-tools.example.com/mcp"
      }
    }
  }
}

resource "aws_bedrockagentcore_policy" "allow_order_lookup" {
  name             = "allow_order_lookup"
  description      = "Callers with the orders scope may look up orders"
  policy_engine_id = aws_bedrockagentcore_policy_engine.tools.policy_engine_id
  validation_mode  = "FAIL_ON_ANY_FINDINGS"

  definition {
    cedar {
      statement = "permit(principal is AgentCore::OAuthUser, action == AgentCore::Action::\"partner-tools___lookup_order\", resource == AgentCore::Gateway::\"${aws_bedrockagentcore_gateway.tools.gateway_arn}\") when { principal.hasTag(\"scope\") && principal.getTag(\"scope\") like \"*orders:read*\" };"
    }
  }
}
