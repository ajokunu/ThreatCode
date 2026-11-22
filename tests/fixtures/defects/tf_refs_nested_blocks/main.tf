# Known defect 6, references inside nested blocks.
# Source of ../tf_refs_nested_blocks.plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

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

locals {
  admin_ports = [22, 3389]
}

resource "aws_lb" "app" {
  name               = "app"
  internal           = true
  load_balancer_type = "application"
  subnets            = ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0bbbbbbbbbbbbbbb2"]
}

resource "aws_lb_target_group" "app" {
  name     = "app"
  port     = 8443
  protocol = "HTTPS"
  vpc_id   = "vpc-0ccccccccccccccc3"
}

# One block deep: default_action { target_group_arn = ... }
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = "arn:aws:acm:us-east-1:123456789012:certificate/0a1b2c3d-1111-2222-3333-0a1b2c3d4e5f"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_kms_key" "data" {
  description         = "data bucket key"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "data" {
  bucket = "example-nested-data"
}

# Two blocks deep: rule { apply_server_side_encryption_by_default { kms_master_key_id = ... } }
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.data.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_security_group" "bastion" {
  name = "bastion"
}

# Two blocks of one set-typed kind, each with its own reference. Terraform orders the
# planned blocks of a set by hash, not by their order here.
resource "aws_security_group" "app" {
  name = "app"

  ingress {
    description     = "from the load balancer"
    from_port       = 8443
    to_port         = 8443
    protocol        = "tcp"
    security_groups = aws_lb.app.security_groups
  }

  ingress {
    description     = "from the bastion"
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    security_groups = [aws_security_group.bastion.id]
  }
}

# A dynamic block. terraform show -json leaves dynamic blocks out of "configuration",
# so the reference to aws_security_group.bastion below cannot be recovered from the plan.
resource "aws_security_group" "admin" {
  name = "admin"

  dynamic "ingress" {
    for_each = local.admin_ports

    content {
      from_port       = ingress.value
      to_port         = ingress.value
      protocol        = "tcp"
      security_groups = [aws_security_group.bastion.id]
    }
  }
}
