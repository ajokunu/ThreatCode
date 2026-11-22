variable "bucket_name" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name
}

# An implicit reference to a resource of the same module
resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "arn:aws:s3:::${var.bucket_name}/*"
      Condition = {
        Bool = { "aws:SecureTransport" = "false" }
      }
    }]
  })
}

# An explicit dependency on a resource of the same module
resource "aws_s3_bucket_versioning" "this" {
  bucket = var.bucket_name

  versioning_configuration {
    status = "Enabled"
  }

  depends_on = [aws_s3_bucket.this]
}

# The module input, used inside a nested block
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = var.kms_key_arn
      sse_algorithm     = "aws:kms"
    }
  }
}

module "logs" {
  source = "./modules/logs"

  bucket_name = "${var.bucket_name}-logs"
}

# An output of the nested module, used by a resource of this module
resource "aws_s3_bucket_logging" "this" {
  bucket        = aws_s3_bucket.this.id
  target_bucket = module.logs.bucket_id
  target_prefix = "access/"
}

output "bucket_arn" {
  value = aws_s3_bucket.this.arn
}

output "log_bucket_id" {
  value = module.logs.bucket_id
}
