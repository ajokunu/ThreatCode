# Reference resolution: blocks that a dynamic block generates are among the planned
# blocks of a resource, while the configuration of a plan holds only the blocks that
# are written out. What a generated block reads is not in the plan.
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

variable "extra" {
  type    = list(string)
  default = ["x", "y"]
}

variable "ports" {
  type    = list(number)
  default = [8080, 8081]
}

resource "aws_s3_bucket" "a" {
  bucket = "example-dynamic-a"
}

resource "aws_s3_bucket" "b" {
  bucket = "example-dynamic-b"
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

resource "aws_iam_role" "r" {
  name               = "dynamic-statements"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# One statement that is written out, on bucket a, and two that a dynamic block
# generates, on bucket b. The plan holds three planned statements and the
# configuration of one.
data "aws_iam_policy_document" "written_first" {
  statement {
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.a.arn]
  }

  dynamic "statement" {
    for_each = var.extra

    content {
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.b.arn}/${statement.value}/*"]
    }
  }
}

resource "aws_iam_role_policy" "written_first" {
  name   = "written-first"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.written_first.json
}

# The same statements with the dynamic block first: the statement that is written out
# is the last planned one, and the only configuration block is the first.
data "aws_iam_policy_document" "generated_first" {
  dynamic "statement" {
    for_each = var.extra

    content {
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.b.arn}/${statement.value}/*"]
    }
  }

  statement {
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.a.arn]
  }
}

resource "aws_iam_role_policy" "generated_first" {
  name   = "generated-first"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.generated_first.json
}

# A generated statement that has the constants of the one written out: which of the
# planned statements the configuration describes cannot be told.
data "aws_iam_policy_document" "alike" {
  statement {
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.a.arn]
  }

  dynamic "statement" {
    for_each = var.extra

    content {
      actions   = ["s3:GetObject"]
      resources = ["${aws_s3_bucket.b.arn}/${statement.value}/*"]
    }
  }
}

resource "aws_iam_role_policy" "alike" {
  name   = "alike"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.alike.json
}

# Only generated statements: the configuration states no statement at all.
data "aws_iam_policy_document" "only_generated" {
  dynamic "statement" {
    for_each = var.extra

    content {
      actions   = ["s3:DeleteObject"]
      resources = ["${aws_s3_bucket.b.arn}/${statement.value}/*"]
    }
  }
}

resource "aws_iam_role_policy" "only_generated" {
  name   = "only-generated"
  role   = aws_iam_role.r.id
  policy = data.aws_iam_policy_document.only_generated.json
}

# Blocks of a set: one ingress rule is written out, two are generated.
resource "aws_security_group" "peer" {
  name = "dynamic-peer"
}

resource "aws_security_group" "admin" {
  name = "dynamic-admin"
}

resource "aws_security_group" "web" {
  name = "dynamic-web"

  ingress {
    description     = "admin"
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    security_groups = [aws_security_group.admin.id]
  }

  dynamic "ingress" {
    for_each = var.ports

    content {
      description     = "peer"
      from_port       = ingress.value
      to_port         = ingress.value
      protocol        = "tcp"
      security_groups = [aws_security_group.peer.id]
    }
  }
}
