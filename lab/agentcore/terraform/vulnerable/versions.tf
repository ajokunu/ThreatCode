# ThreatCode AgentCore lab, Terraform twin of cloudformation/vulnerable.yml.
#
# Do not run terraform here by hand. bin/deploy-terraform.sh copies this
# directory to a working directory outside git, keeps the state there, and
# passes the profile, the Region and the run id as variables. None of them has
# a default, and the provider below reads its credentials from the named
# profile only: the scripts start terraform without AWS variables in its
# environment.

terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
  }
}

provider "aws" {
  region  = var.aws_region
  profile = var.aws_profile

  # On every resource the provider creates, beside the tags each resource sets itself:
  # when this run is to be torn down by. The deploy script passes the time it recorded.
  default_tags {
    tags = {
      ExpiresUtc = var.expires_utc
    }
  }
}
