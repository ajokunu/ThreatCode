# AgentCore fixture deployed_stack, Terraform twin.
# The stack of runtime_exec, already deployed, in the change that adds the operations
# agent: the operations agent may run commands in the ledger agent's runtime, which
# declares no JWT authorizer, so a command there runs with the ledger agent's role. The
# same change opens the ledger agent's resource policy to every principal.
# Source of plan.create.json, from which plan.json is derived as the plan over the
# deployed stack (see plan.provenance.json); nothing here is ever applied.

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

resource "aws_secretsmanager_secret" "ledger" {
  name        = "finance/ledger-credentials"
  description = "Login of the finance ledger, read by the ledger agent"
}

resource "aws_iam_role" "ledger" {
  name               = "ledger-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "ledger" {
  statement {
    sid       = "ReadLedgerCredentials"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.ledger.arn]
  }
}

resource "aws_iam_role_policy" "ledger" {
  name   = "read-ledger-credentials"
  role   = aws_iam_role.ledger.id
  policy = data.aws_iam_policy_document.ledger.json
}

resource "aws_bedrockagentcore_agent_runtime" "ledger" {
  agent_runtime_name = "ledger_agent"
  role_arn           = aws_iam_role.ledger.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/ledger:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    LEDGER_SECRET_ARN = aws_secretsmanager_secret.ledger.arn
  }

  depends_on = [aws_iam_role_policy.ledger]
}

resource "aws_iam_role" "ops" {
  name               = "ops-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

# The operations agent may run diagnostic commands in the ledger agent.
data "aws_iam_policy_document" "ops" {
  statement {
    sid = "RunCommandsInLedgerAgent"
    actions = ["bedrock-agentcore:InvokeAgentRuntimeCommand"]
    resources = [
      aws_bedrockagentcore_agent_runtime.ledger.agent_runtime_arn,
      "${aws_bedrockagentcore_agent_runtime.ledger.agent_runtime_arn}/runtime-endpoint/*",
    ]
  }
}

resource "aws_iam_role_policy" "ops" {
  name   = "ops-diagnostics"
  role   = aws_iam_role.ops.id
  policy = data.aws_iam_policy_document.ops.json
}

resource "aws_bedrockagentcore_agent_runtime" "ops" {
  agent_runtime_name = "ops_agent"
  role_arn           = aws_iam_role.ops.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/ops:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.ops]
}

# The ledger agent's resource policy, opened in this change to every principal with no
# condition, on a runtime that takes calls signed with IAM credentials. The document names
# the runtimes of the account by pattern, so its text is the same in every form.
resource "aws_bedrockagentcore_resource_policy" "ledger_open" {
  resource_arn = aws_bedrockagentcore_agent_runtime.ledger.agent_runtime_arn
  policy       = jsonencode({ Version = "2012-10-17", Statement = [{ Sid = "AnyoneInvokes", Effect = "Allow", Principal = "*", Action = "bedrock-agentcore:InvokeAgentRuntime", Resource = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/*" }] })
}
