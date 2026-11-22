# Reference resolution: an index by each.key and a for expression that filters by it are
# the same names in a plan.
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

variable "workers" {
  type    = set(string)
  default = ["a", "b", "c"]
}

resource "aws_sqs_queue" "per" {
  for_each = var.workers
  name     = "per-${each.key}"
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

resource "aws_iam_role" "worker" {
  for_each           = var.workers
  name               = "worker-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# The idiom: each worker may read its own queue
resource "aws_iam_role_policy" "own_queue" {
  for_each = var.workers
  name     = "own-queue"
  role     = aws_iam_role.worker[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sqs:ReceiveMessage"
      Resource = aws_sqs_queue.per[each.key].arn
    }]
  })
}

# Not the idiom: each worker may send to every queue but its own. For worker "a" the
# deployed policy names the queues "b" and "c", and the plan JSON records this
# expression exactly as it records the one above: aws_sqs_queue.per and each.key.
resource "aws_iam_role_policy" "peer_queues" {
  for_each = var.workers
  name     = "peer-queues"
  role     = aws_iam_role.worker[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sqs:SendMessage"
      Resource = [for k, q in aws_sqs_queue.per : q.arn if k != each.key]
    }]
  })
}

# A constant key: the one case in which the plan names the instance
resource "aws_ssm_parameter" "first_queue" {
  name  = "/queues/first"
  type  = "String"
  value = aws_sqs_queue.per["a"].arn
}

# A splat: every instance, and again no key in the plan
resource "aws_ssm_parameter" "all_queues" {
  name  = "/queues/all"
  type  = "StringList"
  value = join(",", values(aws_sqs_queue.per)[*].arn)
}
