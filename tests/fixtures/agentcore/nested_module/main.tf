# AgentCore reference-resolution control: each agent is a module instance, and its
# execution role comes from a module nested inside that one.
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

resource "aws_kms_key" "memory" {
  description         = "agent memory key"
  enable_key_rotation = true
}

module "agent" {
  source   = "./modules/agent"
  for_each = toset(["billing", "support"])

  name           = each.key
  memory_key_arn = aws_kms_key.memory.arn
}

# A same-key reference to an output of a for_each module
resource "aws_ssm_parameter" "runtime_arn" {
  for_each = toset(["billing", "support"])
  name     = "/agents/${each.key}/runtime-arn"
  type     = "String"
  value    = module.agent[each.key].runtime_arn
}

# A literal key: the role of one agent, which comes from the nested module
resource "aws_ssm_parameter" "billing_role_arn" {
  name  = "/agents/billing/role-arn"
  type  = "String"
  value = module.agent["billing"].role_arn
}
