# AgentCore fixture resource_policy_deny, Terraform twin.
# Two agents whose roles may read any secret, any object, any table and any image.
# Each resource but one bucket carries a resource policy that takes some of it away:
# a Deny for everyone, a Deny for one of the two roles and a Deny under a condition.
# The repository's policy only allows, which takes nothing away.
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

# What both agents' roles may do: read any secret, object and table, pull any image.
data "aws_iam_policy_document" "data_access" {
  statement {
    sid       = "ReadAnySecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadAnyData"
    actions   = ["s3:GetObject", "dynamodb:GetItem"]
    resources = ["*"]
  }

  statement {
    sid = "PullAnyImage"
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:GetAuthorizationToken",
    ]
    resources = ["*"]
  }
}

# A break-glass secret that no workload may read.
resource "aws_secretsmanager_secret" "sealed" {
  name        = "finance/sealed-credentials"
  description = "Break-glass login that no workload may read"
}

resource "aws_secretsmanager_secret_policy" "sealed" {
  secret_arn = aws_secretsmanager_secret.sealed.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyEveryone"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:*"
      Resource  = "*"
    }]
  })
}

# A secret the reporter agent reads and the analyst agent may not.
resource "aws_secretsmanager_secret" "payroll" {
  name        = "finance/payroll-credentials"
  description = "Login of the payroll system, read by the reporter agent"
}

resource "aws_secretsmanager_secret_policy" "payroll" {
  secret_arn = aws_secretsmanager_secret.payroll.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyTheAnalystAgent"
      Effect    = "Deny"
      Principal = { AWS = "arn:aws:iam::123456789012:role/analyst-agent" }
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
    }]
  })
}

# A bucket that refuses every request from outside one VPC endpoint.
resource "aws_s3_bucket" "archive" {
  bucket = "agentcore-fixture-archive"
}

resource "aws_s3_bucket_policy" "archive" {
  bucket = aws_s3_bucket.archive.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyOutsideTheEndpoint"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        "arn:aws:s3:::agentcore-fixture-archive",
        "arn:aws:s3:::agentcore-fixture-archive/*",
      ]
      Condition = { StringNotEquals = { "aws:SourceVpce" = "vpce-0a1b2c3d4e5f60718" } }
    }]
  })
}

# A bucket without a policy.
resource "aws_s3_bucket" "reports" {
  bucket = "agentcore-fixture-reports"
}

# A repository whose policy lets the account pull, and denies nothing.
resource "aws_ecr_repository" "images" {
  name = "shared/base-images"
}

resource "aws_ecr_repository_policy" "images" {
  repository = aws_ecr_repository.images.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PullForTheAccount"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::123456789012:root" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    }]
  })
}

# A table that no one may read.
resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "order_id"

  attribute {
    name = "order_id"
    type = "S"
  }
}

resource "aws_dynamodb_resource_policy" "orders" {
  resource_arn = aws_dynamodb_table.orders.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyEveryone"
      Effect    = "Deny"
      Principal = "*"
      Action    = "dynamodb:*"
      Resource  = aws_dynamodb_table.orders.arn
    }]
  })
}

resource "aws_iam_role" "analyst" {
  name               = "analyst-agent"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_iam_role_policy" "analyst" {
  name   = "analyst-data-access"
  role   = aws_iam_role.analyst.id
  policy = data.aws_iam_policy_document.data_access.json
}

resource "aws_iam_role" "reporter" {
  name               = "reporter-agent"
  assume_role_policy = data.aws_iam_policy_document.agentcore_trust.json
}

resource "aws_iam_role_policy" "reporter" {
  name   = "reporter-data-access"
  role   = aws_iam_role.reporter.id
  policy = data.aws_iam_policy_document.data_access.json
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

  depends_on = [aws_iam_role_policy.analyst]
}

resource "aws_bedrockagentcore_agent_runtime" "reporter" {
  agent_runtime_name = "reporter_agent"
  role_arn           = aws_iam_role.reporter.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents/reporter:latest"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  depends_on = [aws_iam_role_policy.reporter]
}
