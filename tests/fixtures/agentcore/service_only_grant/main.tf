# AgentCore fixture service_only_grant, Terraform twin.
# One agent with its own role, whose only grant for reading data is s3:GetObject on
# every resource under a condition that aws:CalledViaLast equals the AgentCore service
# principal. The agent's own calls get nothing from it; a bucket stands beside it.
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

resource "aws_s3_bucket" "reports" {
  bucket = "agentcore-fixture-courier-reports"
}

resource "aws_iam_role" "courier" {
  name = "courier-agent-runtime"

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

resource "aws_iam_role_policy" "courier" {
  name = "courier-access"
  role = aws_iam_role.courier.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Sid       = "ReadThroughAgentCore"
        Effect    = "Allow"
        Action    = "s3:GetObject"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "aws:CalledViaLast" = "bedrock-agentcore.amazonaws.com"
          }
        }
      },
    ]
  })
}

resource "aws_bedrockagentcore_agent_runtime" "courier" {
  agent_runtime_name = "courier_agent"
  role_arn           = aws_iam_role.courier.arn

  agent_runtime_artifact {
    container_configuration {
      # An image in a repository outside the stack, by its URI as text
      container_uri = "111122223333.dkr.ecr.us-east-1.amazonaws.com/agents/courier:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.courier]
}
