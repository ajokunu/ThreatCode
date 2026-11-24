# AgentCore fixture own_by_name, Terraform twin.
# One agent whose configuration names its own resources by text, not by reference: the
# container URI names the repository its image is in, and MEMORY_NAME holds the name of
# its memory. Its role reaches both through wildcards.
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

resource "aws_ecr_repository" "concierge" {
  name = "agents/concierge"
}

resource "aws_bedrockagentcore_memory" "concierge" {
  name                  = "concierge_notes"
  event_expiry_duration = 30
}

resource "aws_iam_role" "concierge" {
  name = "concierge-agent-runtime"

  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Sid       = "AssumeRolePolicy"
        Effect    = "Allow"
        Principal = {
          Service = "bedrock-agentcore.amazonaws.com"
        }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = "123456789012"
          }
          ArnLike      = {
            "aws:SourceArn" = "arn:aws:bedrock-agentcore:us-east-1:123456789012:*"
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy" "concierge" {
  name = "concierge-access"
  role = aws_iam_role.concierge.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Sid      = "PullImages"
        Effect   = "Allow"
        Action   = [
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
        ]
        Resource = "arn:aws:ecr:us-east-1:123456789012:repository/*"
      },
      {
        Sid      = "EcrToken"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
      },
      {
        Sid      = "ReadConversations"
        Effect   = "Allow"
        Action   = [
          "bedrock-agentcore:GetEvent",
          "bedrock-agentcore:ListEvents",
        ]
        Resource = "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*"
      },
    ]
  })
}

resource "aws_bedrockagentcore_agent_runtime" "concierge" {
  agent_runtime_name = "concierge_agent"
  role_arn           = aws_iam_role.concierge.arn

  agent_runtime_artifact {
    container_configuration {
      # The repository by its URI as text, not by reference
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/concierge:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  # The memory by its name as text, not by reference
  environment_variables = {
    MEMORY_NAME = "concierge_notes"
  }

  depends_on = [aws_iam_role_policy.concierge]
}
