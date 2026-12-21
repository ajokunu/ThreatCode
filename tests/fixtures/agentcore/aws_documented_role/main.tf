# AgentCore fixture aws_documented_role, Terraform twin.
# One agent with the execution role and the trust policy that the AWS documentation
# gives for AgentCore Runtime, word for word, with agentName set to the runtime's name.
# A second image repository, which the agent does not use, stands beside it.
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

resource "aws_ecr_repository" "support" {
  name = "agents/support"
}

# Another team's images; the agent has no use for them.
resource "aws_ecr_repository" "payments" {
  name = "services/payments"
}

resource "aws_iam_role" "support" {
  name = "support-agent-runtime"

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

resource "aws_iam_role_policy" "support" {
  name = "agentcore-runtime-execution"
  role = aws_iam_role.support.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Sid      = "ECRImageAccess"
        Effect   = "Allow"
        Action   = [
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
        ]
        Resource = ["arn:aws:ecr:us-east-1:123456789012:repository/*"]
      },
      {
        Effect   = "Allow"
        Action   = [
          "logs:DescribeLogStreams",
          "logs:CreateLogGroup",
        ]
        Resource = ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/bedrock-agentcore/runtimes/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:PutResourcePolicy"]
        Resource = ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/bedrock-agentcore/runtimes/support_agent-*"]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = ["arn:aws:logs:us-east-1:123456789012:log-group:*"]
      },
      {
        Effect   = "Allow"
        Action   = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = ["arn:aws:logs:us-east-1:123456789012:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*"]
      },
      {
        Sid      = "ECRTokenAccess"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = [
          "xray:PutTraceSegments",
          "xray:PutTelemetryRecords",
          "xray:GetSamplingRules",
          "xray:GetSamplingTargets",
        ]
        Resource = ["*"]
      },
      {
        Effect    = "Allow"
        Resource  = "*"
        Action    = "cloudwatch:PutMetricData"
        Condition = {
          StringEquals = {
            "cloudwatch:namespace" = "bedrock-agentcore"
          }
        }
      },
      {
        Sid      = "GetAgentAccessToken"
        Effect   = "Allow"
        Action   = [
          "bedrock-agentcore:GetWorkloadAccessToken",
          "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
          "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
        ]
        Resource = [
          "arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default",
          "arn:aws:bedrock-agentcore:us-east-1:123456789012:workload-identity-directory/default/workload-identity/support_agent-*",
        ]
      },
      {
        Sid      = "BedrockModelInvocation"
        Effect   = "Allow"
        Action   = [
          "bedrock:InvokeModel",
          "bedrock:InvokeModelWithResponseStream",
        ]
        Resource = [
          "arn:aws:bedrock:*::foundation-model/*",
          "arn:aws:bedrock:us-east-1:123456789012:*",
        ]
      },
    ]
  })
}

resource "aws_bedrockagentcore_agent_runtime" "support" {
  agent_runtime_name = "support_agent"
  role_arn           = aws_iam_role.support.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "${aws_ecr_repository.support.repository_url}:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.support]
}
