# AgentCore fixture harness, Terraform twin.
# A harness with its own execution role, which calls models and reads one secret, and
# an agent whose role may run commands in the harness, named by reference.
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

resource "aws_secretsmanager_secret" "research" {
  name        = "research/search-api-key"
  description = "Key of the search service, read by the research harness"
}

resource "aws_iam_role" "research_harness" {
  name               = "research-harness"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "research_harness" {
  statement {
    sid = "InvokeModels"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
    ]
    resources = ["arn:aws:bedrock:us-east-1::foundation-model/*"]
  }

  statement {
    sid       = "ReadSearchApiKey"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.research.arn]
  }
}

resource "aws_iam_role_policy" "research_harness" {
  name   = "research-harness"
  role   = aws_iam_role.research_harness.id
  policy = data.aws_iam_policy_document.research_harness.json
}

resource "aws_bedrockagentcore_harness" "research" {
  harness_name       = "research_harness"
  execution_role_arn = aws_iam_role.research_harness.arn

  model {
    bedrock_model_config {
      model_id = "anthropic.claude-sonnet-4-20250514"
    }
  }

  system_prompt {
    text = "You research questions for the coordinator and name your sources."
  }

  depends_on = [aws_iam_role_policy.research_harness]
}

resource "aws_iam_role" "coordinator" {
  name               = "coordinator-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

# The coordinator may run diagnostic commands in the research harness.
data "aws_iam_policy_document" "coordinator" {
  statement {
    sid = "RunCommandsInResearchHarness"
    actions = ["bedrock-agentcore:InvokeAgentRuntimeCommand"]
    resources = [
      aws_bedrockagentcore_harness.research.arn,
      "${aws_bedrockagentcore_harness.research.arn}/harness-endpoint/*",
    ]
  }
}

resource "aws_iam_role_policy" "coordinator" {
  name   = "harness-diagnostics"
  role   = aws_iam_role.coordinator.id
  policy = data.aws_iam_policy_document.coordinator.json
}

resource "aws_bedrockagentcore_agent_runtime" "coordinator" {
  agent_runtime_name = "coordinator_agent"
  role_arn           = aws_iam_role.coordinator.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/coordinator:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    RESEARCH_HARNESS_ARN = aws_bedrockagentcore_harness.research.arn
  }

  depends_on = [aws_iam_role_policy.coordinator]
}
