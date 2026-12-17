# AgentCore fixture computed_policy, Terraform twin.
# One agent whose role policy is unknown at plan time: it is a jsonencode of a document
# that holds the ARN of a memory that does not exist yet, so the whole policy text is
# computed, and plan JSON keeps no expression to recover the statements from.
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

resource "aws_bedrockagentcore_memory" "notes" {
  name                  = "notes_memory"
  event_expiry_duration = 30
}

resource "aws_iam_role" "notes" {
  name               = "notes-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_iam_role_policy" "notes" {
  name = "notes-agent-access"
  role = aws_iam_role.notes.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "OwnMemory"
        Effect = "Allow"
        Action = [
          "bedrock-agentcore:CreateEvent",
          "bedrock-agentcore:ListEvents",
          "bedrock-agentcore:RetrieveMemoryRecords",
        ]
        Resource = aws_bedrockagentcore_memory.notes.arn
      },
    ]
  })
}

resource "aws_bedrockagentcore_agent_runtime" "notes" {
  agent_runtime_name = "notes_agent"
  role_arn           = aws_iam_role.notes.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/notes:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    MEMORY_ID = aws_bedrockagentcore_memory.notes.id
  }

  depends_on = [aws_iam_role_policy.notes]
}
