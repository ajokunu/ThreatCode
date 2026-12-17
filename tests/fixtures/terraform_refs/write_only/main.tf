# Reference resolution: a write-only argument is null in a plan although the
# configuration sets it. Terraform never stores its value, in the plan or in state.
# Source of plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

terraform {
  required_version = ">= 1.11"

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

variable "token" {
  type    = string
  default = "from-a-variable"
}

variable "passing" {
  type      = string
  default   = "from-an-ephemeral-variable"
  ephemeral = true
}

# Not set anywhere: the argument below evaluates to null, which is "not set"
variable "kms_key_id" {
  type    = string
  default = null
}

resource "aws_secretsmanager_secret" "app" {
  name       = "write-only-app"
  kms_key_id = var.kms_key_id
}

# A write-only argument set from a constant
resource "aws_secretsmanager_secret_version" "constant" {
  secret_id                = aws_secretsmanager_secret.app.id
  secret_string_wo         = "from-a-constant"
  secret_string_wo_version = 1
}

# A write-only argument set from a variable
resource "aws_ssm_parameter" "variable" {
  name             = "/write-only/variable"
  type             = "SecureString"
  value_wo         = var.token
  value_wo_version = 1
}

# A write-only argument set from an ephemeral value, which only such an argument takes
resource "aws_ssm_parameter" "ephemeral" {
  name             = "/write-only/ephemeral"
  type             = "SecureString"
  value_wo         = var.passing
  value_wo_version = 1
}

# The same resource type with the ordinary argument, for comparison
resource "aws_ssm_parameter" "ordinary" {
  name  = "/write-only/ordinary"
  type  = "String"
  value = "plain"
}
