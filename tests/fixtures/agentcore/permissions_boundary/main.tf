# AgentCore fixture permissions_boundary, Terraform twin.
# The stack of shared_wildcard_role with a permissions boundary on the shared role that
# allows images, memory, models and logs only.
# The boundary's ARN is unknown at plan time, so the cap cannot be proven from the plan.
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

# The most an agent role may do: pull images, use memory, call models, write logs.
data "aws_iam_policy_document" "agent_boundary" {
  statement {
    sid       = "PullImages"
    actions   = ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = ["*"]
  }

  statement {
    sid = "UseMemory"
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
    resources = ["*"]
  }

  statement {
    sid       = "InvokeModels"
    actions   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    resources = ["*"]
  }

  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "agent_boundary" {
  name        = "agent-boundary"
  description = "The most an agent role may do: pull images, use memory, call models, write logs"
  policy      = data.aws_iam_policy_document.agent_boundary.json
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

# One execution role for both agents.
resource "aws_iam_role" "agent" {
  name                 = "agents-shared-runtime"
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  permissions_boundary = aws_iam_policy.agent_boundary.arn
}

# The statements of the starter toolkit's first role template that the cross-agent
# chain uses, with the account and Region written out as the toolkit rendered them.
data "aws_iam_policy_document" "agent" {
  statement {
    sid       = "ECRImageAccess"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = ["arn:aws:ecr:us-east-1:123456789012:repository/*"]
  }

  statement {
    sid       = "ECRTokenAccess"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid = "BedrockAgentCoreRuntime"
    actions = [
      "bedrock-agentcore:InvokeAgentRuntime",
      "bedrock-agentcore:InvokeAgentRuntimeForUser",
    ]
    resources = ["arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*"]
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
    resources = ["arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/*"]
  }

  statement {
    sid = "BedrockAgentCoreCodeInterpreter"
    actions = [
      "bedrock-agentcore:CreateCodeInterpreter",
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
      "bedrock-agentcore:StopCodeInterpreterSession",
      "bedrock-agentcore:DeleteCodeInterpreter",
      "bedrock-agentcore:ListCodeInterpreters",
      "bedrock-agentcore:GetCodeInterpreter",
      "bedrock-agentcore:GetCodeInterpreterSession",
      "bedrock-agentcore:ListCodeInterpreterSessions",
    ]
    resources = [
      "arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/*",
      "arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter/*",
      "arn:aws:bedrock-agentcore:us-east-1:123456789012:code-interpreter-custom/*",
    ]
  }
}

resource "aws_iam_role_policy" "agent" {
  name   = "agents-shared-access"
  role   = aws_iam_role.agent.id
  policy = data.aws_iam_policy_document.agent.json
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
  role_arn           = aws_iam_role.agent.arn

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

  depends_on = [aws_iam_role_policy.agent]
}

resource "aws_bedrockagentcore_agent_runtime" "support" {
  agent_runtime_name = "support_agent"
  role_arn           = aws_iam_role.agent.arn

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

  depends_on = [aws_iam_role_policy.agent]
}
