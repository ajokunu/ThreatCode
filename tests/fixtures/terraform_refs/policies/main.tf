# Reference resolution: computed attributes and IAM policies.
# Source of plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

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

variable "prefix" {
  type    = string
  default = "reports"
}

locals {
  queue_arn = aws_sqs_queue.jobs.arn
}

resource "aws_s3_bucket" "data" {
  bucket = "example-refs-data"
}

resource "aws_kms_key" "data" {
  description         = "data key"
  enable_key_rotation = true
}

resource "aws_sqs_queue" "jobs" {
  name = "jobs"
}

# Known at plan time: Terraform renders it, and it never shows up as a planned resource
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = ["123456789012"]
    }
  }
}

# kms_key_id is absent, permissions_boundary is absent, arn is computed
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# Computed: its statements refer to ARNs that only exist after apply
data "aws_iam_policy_document" "read" {
  statement {
    sid     = "ReadObjects"
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      aws_s3_bucket.data.arn,
      "${aws_s3_bucket.data.arn}/${var.prefix}/*",
      "arn:aws:s3:::example-fixed-bucket",
    ]
  }

  statement {
    sid       = "DenyOtherKeys"
    effect    = "Deny"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    condition {
      test     = "ArnNotEquals"
      variable = "kms:ResourceArn"
      values   = [aws_kms_key.data.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = ["us-east-1"]
    }
  }
}

resource "aws_iam_role_policy" "read" {
  name   = "read"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.read.json
}

# jsonencode over a computed value: the plan holds no text for this policy
resource "aws_iam_role_policy" "encoded" {
  name = "encoded"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = aws_kms_key.data.arn
    }]
  })
}

# jsonencode over constants: Terraform renders it at plan time
resource "aws_iam_role_policy" "constant" {
  name = "constant"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "logs:PutLogEvents"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:/app/*"
    }]
  })
}

# A reference that goes through a local value: locals are not part of the plan JSON
resource "aws_iam_role_policy" "through_local" {
  name = "through-local"
  role = aws_iam_role.app.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sqs:SendMessage"
      Resource = local.queue_arn
    }]
  })
}

# A policy document that merges another one
data "aws_iam_policy_document" "merged" {
  source_policy_documents = [data.aws_iam_policy_document.read.json]

  statement {
    actions   = ["sqs:ReceiveMessage"]
    resources = [aws_sqs_queue.jobs.arn]
  }
}

resource "aws_iam_policy" "merged" {
  name   = "merged"
  policy = data.aws_iam_policy_document.merged.json
}

# A trust policy that names another role of this plan. The two principals blocks are a
# set: Terraform orders the planned blocks by hash, not by their order here, so the
# reference has to be paired with its block by the constant "type" beside it.
data "aws_iam_policy_document" "delegate_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.app.arn]
    }
  }
}

resource "aws_iam_role" "delegate" {
  name               = "delegate"
  assume_role_policy = data.aws_iam_policy_document.delegate_trust.json
}
