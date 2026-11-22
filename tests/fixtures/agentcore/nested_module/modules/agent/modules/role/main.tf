variable "name" {
  type = string
}

variable "memory_arn" {
  type = string
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = "agent-${var.name}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

data "aws_iam_policy_document" "memory" {
  statement {
    actions   = ["bedrock-agentcore:GetMemory", "bedrock-agentcore:RetrieveMemoryRecords"]
    resources = [var.memory_arn]
  }
}

# An implicit reference to a resource of the same module
resource "aws_iam_role_policy" "memory" {
  name   = "own-memory"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.memory.json
}

output "arn" {
  value = aws_iam_role.this.arn
}
