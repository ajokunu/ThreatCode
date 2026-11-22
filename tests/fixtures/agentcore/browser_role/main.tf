# AgentCore fixture browser_role, Terraform twin.
# An agent that may drive two custom browsers: one with an execution role that reads a
# secret, one with no execution role.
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

resource "aws_secretsmanager_secret" "portal_login" {
  name        = "support/portal-login"
  description = "Login of the supplier portal, read by the portal browser"
}

resource "aws_iam_role" "portal_browser" {
  name               = "portal-browser"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "portal_browser" {
  statement {
    sid       = "ReadPortalLogin"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.portal_login.arn]
  }
}

resource "aws_iam_role_policy" "portal_browser" {
  name   = "read-portal-login"
  role   = aws_iam_role.portal_browser.id
  policy = data.aws_iam_policy_document.portal_browser.json
}

resource "aws_bedrockagentcore_browser" "portal" {
  name               = "portal_browser"
  description        = "Signs in to the supplier portal"
  execution_role_arn = aws_iam_role.portal_browser.arn

  network_configuration {
    network_mode = "PUBLIC"
  }
}

resource "aws_bedrockagentcore_browser" "research" {
  name        = "research_browser"
  description = "Reads public pages; it has no execution role"

  network_configuration {
    network_mode = "PUBLIC"
  }
}

resource "aws_iam_role" "assistant" {
  name               = "assistant-agent-runtime"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

data "aws_iam_policy_document" "assistant" {
  statement {
    sid = "StartBrowserSessions"
    actions = ["bedrock-agentcore:StartBrowserSession"]
    resources = [
      aws_bedrockagentcore_browser.portal.browser_arn,
      aws_bedrockagentcore_browser.research.browser_arn,
    ]
  }

  statement {
    sid       = "ConnectBrowserStreams"
    actions   = ["bedrock-agentcore:ConnectBrowserAutomationStream"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "assistant" {
  name   = "use-browsers"
  role   = aws_iam_role.assistant.id
  policy = data.aws_iam_policy_document.assistant.json
}

resource "aws_bedrockagentcore_agent_runtime" "assistant" {
  agent_runtime_name = "assistant_agent"
  role_arn           = aws_iam_role.assistant.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/assistant:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  environment_variables = {
    PORTAL_BROWSER_ID   = aws_bedrockagentcore_browser.portal.browser_id
    RESEARCH_BROWSER_ID = aws_bedrockagentcore_browser.research.browser_id
  }

  depends_on = [aws_iam_role_policy.assistant]
}
