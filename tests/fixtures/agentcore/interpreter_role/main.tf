# AgentCore fixture interpreter_role, Terraform twin.
# An agent with the two session actions on two code interpreters: one with an execution
# role that reads a secret, one with no execution role.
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

resource "aws_secretsmanager_secret" "warehouse" {
  name        = "analytics/warehouse-credentials"
  description = "Login of the reporting warehouse, read by the warehouse code interpreter"
}

resource "aws_iam_role" "warehouse_interpreter" {
  name               = "warehouse-interpreter"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "warehouse_interpreter" {
  statement {
    sid       = "ReadWarehouseCredentials"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.warehouse.arn]
  }
}

resource "aws_iam_role_policy" "warehouse_interpreter" {
  name   = "read-warehouse-credentials"
  role   = aws_iam_role.warehouse_interpreter.id
  policy = data.aws_iam_policy_document.warehouse_interpreter.json
}

resource "aws_bedrockagentcore_code_interpreter" "warehouse" {
  name               = "warehouse_interpreter"
  description        = "Runs queries against the reporting warehouse"
  execution_role_arn = aws_iam_role.warehouse_interpreter.arn

  network_configuration {
    network_mode = "SANDBOX"
  }
}

resource "aws_bedrockagentcore_code_interpreter" "scratch" {
  name        = "scratch_interpreter"
  description = "Runs throwaway calculations; it has no execution role"

  network_configuration {
    network_mode = "SANDBOX"
  }
}

resource "aws_iam_role" "analyst" {
  name               = "analyst-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "analyst" {
  statement {
    sid = "UseInterpreters"
    actions = [
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
    ]
    resources = [
      aws_bedrockagentcore_code_interpreter.warehouse.code_interpreter_arn,
      aws_bedrockagentcore_code_interpreter.scratch.code_interpreter_arn,
    ]
  }
}

resource "aws_iam_role_policy" "analyst" {
  name   = "use-interpreters"
  role   = aws_iam_role.analyst.id
  policy = data.aws_iam_policy_document.analyst.json
}

resource "aws_bedrockagentcore_agent_runtime" "analyst" {
  agent_runtime_name = "analyst_agent"
  role_arn           = aws_iam_role.analyst.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/analyst:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    WAREHOUSE_INTERPRETER_ID = aws_bedrockagentcore_code_interpreter.warehouse.code_interpreter_id
    SCRATCH_INTERPRETER_ID   = aws_bedrockagentcore_code_interpreter.scratch.code_interpreter_id
  }

  depends_on = [aws_iam_role_policy.analyst]
}
