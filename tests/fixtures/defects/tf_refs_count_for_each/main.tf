# Known defect 6, count and for_each instances.
# Source of ../tf_refs_count_for_each.plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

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

variable "services" {
  type    = set(string)
  default = ["api", "worker"]
}

resource "aws_security_group" "web" {
  name = "web"
}

# count: every instance keeps the reference to the security group
resource "aws_instance" "web" {
  count                  = 2
  ami                    = "ami-0abcdef1234567890"
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.web.id]
}

# A splat over a counted resource reaches every instance
resource "aws_elb" "web" {
  name               = "web"
  availability_zones = ["us-east-1a"]
  instances          = aws_instance.web[*].id
  security_groups    = [aws_security_group.web.id]

  listener {
    instance_port     = 80
    instance_protocol = "http"
    lb_port           = 80
    lb_protocol       = "http"
  }
}

# An indexed reference reaches only that instance
resource "aws_eip" "first" {
  domain   = "vpc"
  instance = aws_instance.web[0].id
}

# count.index pairs each volume attachment with the instance of the same index
resource "aws_ebs_volume" "data" {
  count             = 2
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = true
}

resource "aws_volume_attachment" "data" {
  count       = 2
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data[count.index].id
  instance_id = aws_instance.web[count.index].id
}

resource "aws_kms_key" "logs" {
  description         = "log group key"
  enable_key_rotation = true
}

# for_each: every instance keeps the reference to the key
resource "aws_cloudwatch_log_group" "service" {
  for_each          = var.services
  name              = each.key
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# each.key pairs each role with nothing else, and each policy with its own role and its
# own log group: a same-key reference from one for_each resource to another
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "service" {
  for_each           = var.services
  name               = "service-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "write_logs" {
  for_each = var.services

  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.service[each.key].arn}:*"]
  }
}

resource "aws_iam_role_policy" "write_logs" {
  for_each = var.services
  name     = "write-logs"
  role     = aws_iam_role.service[each.key].id
  policy   = data.aws_iam_policy_document.write_logs[each.key].json
}

# A literal key reaches only that instance
resource "aws_cloudwatch_log_subscription_filter" "api_errors" {
  name            = "api-errors"
  log_group_name  = aws_cloudwatch_log_group.service["api"].name
  filter_pattern  = "ERROR"
  destination_arn = "arn:aws:lambda:us-east-1:123456789012:function:alerts"
}

# A for expression over a for_each resource reaches every instance
resource "aws_ssm_parameter" "log_groups" {
  name  = "/logs/groups"
  type  = "String"
  value = join(",", [for group in aws_cloudwatch_log_group.service : group.arn])
}

# for_each chained on another resource: each.value is the role with the same key
resource "aws_iam_role_policy_attachment" "read_only" {
  for_each   = aws_iam_role.service
  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
