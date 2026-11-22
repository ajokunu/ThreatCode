# AgentCore fixture anonymous_gateway, Terraform twin.
# A gateway with no inbound auth, no policy engine and no customer managed key, in
# front of a partner's remote MCP server that is called with the gateway's own role.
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

resource "aws_bedrockagentcore_gateway" "tools" {
  name            = "tools-gateway"
  description     = "Tools for the shop's agents"
  role_arn        = aws_iam_role.gateway.arn
  authorizer_type = "NONE"
  protocol_type   = "MCP"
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
