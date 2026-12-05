# Reference resolution: what a plan cannot say about a policy that is known after apply.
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

resource "aws_s3_bucket" "data" {
  bucket = "example-assumed-data"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name               = "assumed-app"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# Deferred to apply: its resources are ARNs that only exist after apply
data "aws_iam_policy_document" "read" {
  statement {
    sid       = "ReadObjects"
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
  }
}

# The idiom: the document is assigned unchanged
resource "aws_iam_role_policy" "plain" {
  name   = "plain"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.read.json
}

# Not the idiom: a function rewrites the document. The policy that is deployed allows
# s3:*, and the plan JSON records this expression exactly as it records the one above.
resource "aws_iam_role_policy" "replaced" {
  name   = "replaced"
  role   = aws_iam_role.app.id
  policy = replace(data.aws_iam_policy_document.read.json, "s3:GetObject", "s3:*")
}

# IAM policy variables. The data source writes them as "&{...}", because "${...}" is
# Terraform's own interpolation, and the provider renders them as "${...}". This
# document holds nothing unknown, so Terraform renders it at plan time: the planned
# policy below shows what the provider makes of each argument.
data "aws_iam_policy_document" "people_rendered" {
  statement {
    sid     = "People"
    actions = ["s3:GetObject", "s3:PutObject"]
    resources = [
      "arn:aws:s3:::example-people/people/&{aws:username}",
      "arn:aws:s3:::example-people/people/&{aws:username}/*",
    ]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["people/&{aws:username}/*"]
    }
  }

  statement {
    sid           = "NotTheAudit"
    effect        = "Deny"
    actions       = ["s3:DeleteObject"]
    not_resources = ["arn:aws:s3:::example-people/audit/&{aws:PrincipalTag/team}/*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:user/&{aws:PrincipalTag/owner}"]
    }
  }
}

resource "aws_iam_policy" "people_rendered" {
  name   = "people-rendered"
  policy = data.aws_iam_policy_document.people_rendered.json
}

# The same two statements, and a third one that is unknown until apply. Terraform
# defers the whole document, so its statements have to be recovered from the plan, and
# what is recovered has to read as the provider would render it.
data "aws_iam_policy_document" "people_deferred" {
  statement {
    sid     = "People"
    actions = ["s3:GetObject", "s3:PutObject"]
    resources = [
      "arn:aws:s3:::example-people/people/&{aws:username}",
      "arn:aws:s3:::example-people/people/&{aws:username}/*",
    ]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["people/&{aws:username}/*"]
    }
  }

  statement {
    sid           = "NotTheAudit"
    effect        = "Deny"
    actions       = ["s3:DeleteObject"]
    not_resources = ["arn:aws:s3:::example-people/audit/&{aws:PrincipalTag/team}/*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::123456789012:user/&{aws:PrincipalTag/owner}"]
    }
  }

  statement {
    sid       = "Data"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.data.arn]
  }
}

resource "aws_iam_policy" "people_deferred" {
  name   = "people-deferred"
  policy = data.aws_iam_policy_document.people_deferred.json
}
