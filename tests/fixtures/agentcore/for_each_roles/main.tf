# AgentCore reference-resolution control: one execution role per agent, made with for_each.
# Each runtime is bound to the role with its own key and to no other.
# Source of plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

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

variable "agents" {
  type    = set(string)
  default = ["billing", "support"]
}

data "aws_iam_policy_document" "trust" {
  statement {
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

resource "aws_iam_role" "agent" {
  for_each           = var.agents
  name               = "agent-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_bedrockagentcore_memory" "agent" {
  for_each              = var.agents
  name                  = "${each.key}_memory"
  event_expiry_duration = 30
}

data "aws_iam_policy_document" "agent" {
  for_each = var.agents

  statement {
    sid = "OwnMemory"
    actions = [
      "bedrock-agentcore:CreateEvent",
      "bedrock-agentcore:GetMemory",
      "bedrock-agentcore:ListEvents",
      "bedrock-agentcore:RetrieveMemoryRecords",
    ]
    resources = [aws_bedrockagentcore_memory.agent[each.key].arn]
  }
}

resource "aws_iam_role_policy" "agent" {
  for_each = var.agents
  name     = "own-memory"
  role     = aws_iam_role.agent[each.key].id
  policy   = data.aws_iam_policy_document.agent[each.key].json
}

resource "aws_bedrockagentcore_agent_runtime" "agent" {
  for_each           = var.agents
  agent_runtime_name = "${each.key}_agent"
  role_arn           = aws_iam_role.agent[each.key].arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents:${each.key}"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    MEMORY_ID = aws_bedrockagentcore_memory.agent[each.key].id
  }
}
