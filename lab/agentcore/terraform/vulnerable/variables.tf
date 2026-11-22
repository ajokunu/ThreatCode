variable "aws_profile" {
  description = "The AWS CLI profile of the lab identity. No default."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9_.@+=-]{0,127}$", var.aws_profile)) && lower(var.aws_profile) != "default"
    error_message = "Name a dedicated profile for the lab identity; the profile named default is refused."
  }
}

variable "aws_region" {
  description = "The AWS Region of the lab. No default."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$", var.aws_region))
    error_message = "Give a Region name such as us-west-2."
  }
}

variable "run_id" {
  description = "Names this run. Part of every resource name and the value of the RunId tag."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,9}$", var.run_id))
    error_message = "The run id must be 3 to 10 lower-case letters and digits, starting with a letter."
  }
}

variable "image_tag" {
  description = "Tag of the proof agent image that the deploy script pushes to both repositories."
  type        = string
  default     = "v1"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9._-]{0,31}$", var.image_tag))
    error_message = "The image tag must be lower-case letters, digits, dots, underscores and hyphens."
  }
}

variable "expires_utc" {
  description = "When this run is to be torn down by, as the deploy script recorded it. No default."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", var.expires_utc))
    error_message = "Give a time in UTC such as 2026-11-22T20:00:00Z."
  }
}
