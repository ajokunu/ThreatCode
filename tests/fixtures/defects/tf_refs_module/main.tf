# Known defect 6, references inside and across modules.
# Source of ../tf_refs_module.plan.json; regenerate with scripts/regen_terraform_fixtures.sh.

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

# Same type and name as the bucket inside the module: a reference written inside the
# module must not land here.
resource "aws_s3_bucket" "this" {
  bucket = "example-root-data"
}

resource "aws_kms_key" "storage" {
  description         = "storage module key"
  enable_key_rotation = true
}

module "storage" {
  source = "./modules/storage"

  bucket_name = "example-module-data"
  # A module input fed by a root resource
  kms_key_arn = aws_kms_key.storage.arn
}

# A module output read by a root resource
resource "aws_ssm_parameter" "bucket_arn" {
  name  = "/storage/bucket-arn"
  type  = "String"
  value = module.storage.bucket_arn
}

# An output of the nested module, passed up through the outer module
resource "aws_ssm_parameter" "log_bucket" {
  name  = "/storage/log-bucket"
  type  = "String"
  value = module.storage.log_bucket_id
}
