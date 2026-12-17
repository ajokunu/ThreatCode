# AgentCore fixture scoped_roles, Terraform twin.
# The stack of shared_wildcard_role after the fix: one execution role per agent, each
# naming its agent's own repository and memory by reference.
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

resource "aws_ecr_repository" "billing" {
  name = "agents/billing"
}

resource "aws_ecr_repository" "support" {
  name = "agents/support"
}

resource "aws_bedrockagentcore_memory" "billing" {
  name                  = "billing_memory"
  event_expiry_duration = 30
}

resource "aws_bedrockagentcore_memory" "support" {
  name                  = "support_memory"
  event_expiry_duration = 30
}

resource "aws_iam_role" "billing" {
  name               = "agent-billing"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "billing" {
  statement {
    sid       = "ECRImageAccess"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [aws_ecr_repository.billing.arn]
  }

  statement {
    sid       = "ECRTokenAccess"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid = "BedrockAgentCoreMemory"
    actions = [
      "bedrock-agentcore:CreateEvent",
      "bedrock-agentcore:GetEvent",
      "bedrock-agentcore:GetMemory",
      "bedrock-agentcore:GetMemoryRecord",
      "bedrock-agentcore:ListActors",
      "bedrock-agentcore:ListEvents",
      "bedrock-agentcore:ListMemoryRecords",
      "bedrock-agentcore:ListSessions",
      "bedrock-agentcore:DeleteEvent",
      "bedrock-agentcore:DeleteMemoryRecord",
      "bedrock-agentcore:RetrieveMemoryRecords",
    ]
    resources = [aws_bedrockagentcore_memory.billing.arn]
  }

  statement {
    sid = "BedrockAgentCoreCodeInterpreter"
    actions = [
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
      "bedrock-agentcore:StopCodeInterpreterSession",
      "bedrock-agentcore:GetCodeInterpreterSession",
      "bedrock-agentcore:ListCodeInterpreterSessions",
    ]
    resources = ["arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/aws.codeinterpreter.v1"]
  }
}

resource "aws_iam_role_policy" "billing" {
  name   = "billing-own-resources"
  role   = aws_iam_role.billing.id
  policy = data.aws_iam_policy_document.billing.json
}

resource "aws_iam_role" "support" {
  name               = "agent-support"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "support" {
  statement {
    sid       = "ECRImageAccess"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [aws_ecr_repository.support.arn]
  }

  statement {
    sid       = "ECRTokenAccess"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid = "BedrockAgentCoreMemory"
    actions = [
      "bedrock-agentcore:CreateEvent",
      "bedrock-agentcore:GetEvent",
      "bedrock-agentcore:GetMemory",
      "bedrock-agentcore:GetMemoryRecord",
      "bedrock-agentcore:ListActors",
      "bedrock-agentcore:ListEvents",
      "bedrock-agentcore:ListMemoryRecords",
      "bedrock-agentcore:ListSessions",
      "bedrock-agentcore:DeleteEvent",
      "bedrock-agentcore:DeleteMemoryRecord",
      "bedrock-agentcore:RetrieveMemoryRecords",
    ]
    resources = [aws_bedrockagentcore_memory.support.arn]
  }

  statement {
    sid = "BedrockAgentCoreCodeInterpreter"
    actions = [
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
      "bedrock-agentcore:StopCodeInterpreterSession",
      "bedrock-agentcore:GetCodeInterpreterSession",
      "bedrock-agentcore:ListCodeInterpreterSessions",
    ]
    resources = ["arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/aws.codeinterpreter.v1"]
  }
}

resource "aws_iam_role_policy" "support" {
  name   = "support-own-resources"
  role   = aws_iam_role.support.id
  policy = data.aws_iam_policy_document.support.json
}

resource "aws_secretsmanager_secret" "warehouse" {
  name        = "analytics/warehouse-credentials"
  description = "Login of the reporting warehouse, read by the reports code interpreter"
}

resource "aws_iam_role" "reports_interpreter" {
  name               = "reports-interpreter"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "reports_interpreter" {
  statement {
    sid       = "ReadWarehouseCredentials"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.warehouse.arn]
  }
}

resource "aws_iam_role_policy" "reports_interpreter" {
  name   = "read-warehouse-credentials"
  role   = aws_iam_role.reports_interpreter.id
  policy = data.aws_iam_policy_document.reports_interpreter.json
}

resource "aws_bedrockagentcore_code_interpreter" "reports" {
  name               = "reports_interpreter"
  description        = "Runs the monthly reports against the warehouse"
  execution_role_arn = aws_iam_role.reports_interpreter.arn

  network_configuration {
    network_mode = "SANDBOX"
  }
}

resource "aws_bedrockagentcore_agent_runtime" "billing" {
  agent_runtime_name = "billing_agent"
  role_arn           = aws_iam_role.billing.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "${aws_ecr_repository.billing.repository_url}:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    MEMORY_ID = aws_bedrockagentcore_memory.billing.id
  }

  depends_on = [aws_iam_role_policy.billing]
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

  environment_variables = {
    MEMORY_ID = aws_bedrockagentcore_memory.support.id
  }

  depends_on = [aws_iam_role_policy.support]
}
