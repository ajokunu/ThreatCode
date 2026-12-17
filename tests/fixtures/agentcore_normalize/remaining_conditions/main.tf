# Fixture remaining_conditions of the normalizer tests, Terraform twin.
# One stack that makes the single-resource conditions hold that no fixture under
# tests/fixtures/agentcore makes hold: a gateway with a JWT authorizer that checks the
# issuer only, debug exceptions and a policy engine that only logs, a target with a
# static API key, a second gateway that authenticates callers and authorizes none, an
# agent with a literal credential in its environment and a resource policy open to
# everyone, a code interpreter on the public network, and a policy that permits
# everything and ignores validation findings.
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
  name               = "orders-gateway"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_iam_role" "forwarding_gateway" {
  name               = "forwarding-gateway"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_iam_role" "agent" {
  name               = "orders-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_bedrockagentcore_policy_engine" "orders" {
  name        = "orders_policy_engine"
  description = "Evaluates every tool call of the orders gateway and enforces none"
}

# A JWT authorizer that names no audience, client, scope or claim; granular exception
# messages; a policy engine that logs its decisions and enforces none.
resource "aws_bedrockagentcore_gateway" "orders" {
  name            = "orders-gateway"
  description     = "Order tools, still as they were set up for the first demo"
  role_arn        = aws_iam_role.gateway.arn
  authorizer_type = "CUSTOM_JWT"
  protocol_type   = "MCP"
  exception_level = "DEBUG"

  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url = "https://login.example.com/.well-known/openid-configuration"
    }
  }

  policy_engine_configuration {
    arn  = aws_bedrockagentcore_policy_engine.orders.policy_engine_arn
    mode = "LOG_ONLY"
  }
}

# A gateway that checks the signature of a call and authorizes no caller.
resource "aws_bedrockagentcore_gateway" "forwarding" {
  name            = "forwarding-gateway"
  description     = "Checks that a call is signed and leaves every other decision to the tools behind it"
  role_arn        = aws_iam_role.forwarding_gateway.arn
  authorizer_type = "AUTHENTICATE_ONLY"
  protocol_type   = "MCP"
}

# The partner's API is called with one static API key, whoever calls the gateway.
resource "aws_bedrockagentcore_gateway_target" "partner_api" {
  name               = "partner-api"
  description        = "The partner's order API, described by an OpenAPI document"
  gateway_identifier = aws_bedrockagentcore_gateway.orders.gateway_id

  credential_provider_configuration {
    api_key {
      provider_arn              = "arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/apikeycredentialprovider/partner-api"
      credential_location       = "HEADER"
      credential_parameter_name = "X-API-Key"
    }
  }

  target_configuration {
    mcp {
      open_api_schema {
        s3 {
          uri = "s3://example-shop-artifacts/openapi/partner-orders.json"
        }
      }
    }
  }
}

# The policy permits every principal every action on the gateway's tools, is created
# whatever the Cedar analyzer finds, and the engine it is in only logs.
resource "aws_bedrockagentcore_policy" "permit_all" {
  name             = "permit_all"
  description      = "Left over from the first demo: lets every caller call every tool"
  policy_engine_id = aws_bedrockagentcore_policy_engine.orders.policy_engine_id
  validation_mode  = "IGNORE_ALL_FINDINGS"

  definition {
    cedar {
      statement = "permit(principal, action, resource);"
    }
  }
}

# The agent holds the key of the payment provider as a literal in its environment.
resource "aws_bedrockagentcore_agent_runtime" "orders" {
  agent_runtime_name = "orders_agent"
  role_arn           = aws_iam_role.agent.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/orders:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    PAYMENTS_API_KEY = "0c4e7a9d2b5f8e1a3c6d9f2b4e7a0c5d"
    LOG_LEVEL        = "info"
  }
}

resource "aws_bedrockagentcore_agent_runtime_endpoint" "orders_live" {
  name             = "orders_live"
  description      = "The endpoint the shop's backend calls"
  agent_runtime_id = aws_bedrockagentcore_agent_runtime.orders.agent_runtime_id
}

# Everyone may invoke the agent: a wildcard principal with no condition, on a runtime
# that takes calls signed with IAM credentials. The document names the runtimes of the
# account by pattern, so it is known when the plan is made.
resource "aws_bedrockagentcore_resource_policy" "orders_open" {
  resource_arn = aws_bedrockagentcore_agent_runtime.orders.agent_runtime_arn
  policy       = jsonencode({ Version = "2012-10-17", Statement = [{ Sid = "AnyoneInvokes", Effect = "Allow", Principal = "*", Action = "bedrock-agentcore:InvokeAgentRuntime", Resource = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*" }] })
}

# A code interpreter with full internet access.
resource "aws_bedrockagentcore_code_interpreter" "scratch" {
  name        = "scratch_interpreter"
  description = "Runs what the orders agent writes, with outbound internet access"

  network_configuration {
    network_mode = "PUBLIC"
  }
}

resource "aws_bedrockagentcore_workload_identity" "orders" {
  name = "orders-agent"
}
