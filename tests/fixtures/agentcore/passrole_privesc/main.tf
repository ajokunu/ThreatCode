# AgentCore fixture passrole_privesc, Terraform twin.
# An agent whose role may pass any role of the account, create a code interpreter and
# run code in custom interpreters, beside a pipeline role that reads a secret and
# trusts the AgentCore service without source conditions.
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

# A trust policy that names the service and pins no source.
data "aws_iam_policy_document" "service_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
  }
}

resource "aws_secretsmanager_secret" "ledger" {
  name        = "finance/ledger-credentials"
  description = "Login of the finance ledger, read by the ledger pipeline"
}

# The role of a ledger pipeline that is deployed elsewhere.
resource "aws_iam_role" "pipeline" {
  name               = "ledger-pipeline"
  assume_role_policy = data.aws_iam_policy_document.service_trust.json
}

data "aws_iam_policy_document" "pipeline" {
  statement {
    sid       = "ReadLedgerCredentials"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.ledger.arn]
  }
}

resource "aws_iam_role_policy" "pipeline" {
  name   = "read-ledger-credentials"
  role   = aws_iam_role.pipeline.id
  policy = data.aws_iam_policy_document.pipeline.json
}

resource "aws_iam_role" "intake" {
  name               = "intake-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "intake" {
  statement {
    sid       = "PassRoles"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::123456789012:role/*"]
  }

  statement {
    sid       = "CreateInterpreters"
    actions   = ["bedrock-agentcore:CreateCodeInterpreter"]
    resources = ["*"]
  }

  statement {
    sid = "UseInterpreters"
    actions = [
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
    ]
    resources = ["arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*"]
  }
}

resource "aws_iam_role_policy" "intake" {
  name   = "intake-tools"
  role   = aws_iam_role.intake.id
  policy = data.aws_iam_policy_document.intake.json
}

resource "aws_bedrockagentcore_agent_runtime" "intake" {
  agent_runtime_name = "intake_agent"
  role_arn           = aws_iam_role.intake.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/intake:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.intake]
}
