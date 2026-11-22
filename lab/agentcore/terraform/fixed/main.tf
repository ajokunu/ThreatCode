# ThreatCode AgentCore lab, FIXED stack, Terraform twin of cloudformation/fixed.yml.
#
# The same resources as the vulnerable stack, at the same addresses, with one execution role
# per agent, each scoped by reference to that agent's own repository, memory and log groups.
# Every proof of the lab must end in AccessDenied against this stack. Names and tags match
# the CloudFormation template and labkit/naming.py; tests/test_lab checks both.
# Deploy only with bin/deploy-terraform.sh. See RUNBOOK.md.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  prefix     = "tc_aclab_${var.run_id}_"
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  agentcore_arn = "arn:${local.partition}:bedrock-agentcore:${var.aws_region}:${local.account_id}"
  logs_arn      = "arn:${local.partition}:logs:${var.aws_region}:${local.account_id}"
  ecr_arn       = "arn:${local.partition}:ecr:${var.aws_region}:${local.account_id}"

  tags = {
    Project = "threatcode-agentcore-lab"
    RunId   = var.run_id
  }

  # Every role carries this permissions boundary. An administrator creates the policy once,
  # from iam/lab-permissions-boundary.json; the lab identity may only create and change
  # roles that carry it.
  boundary_arn = "arn:${local.partition}:iam::${local.account_id}:policy/tc_aclab_permissions_boundary"

  untagged_images_expire = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "untagged images go after one day"
      selection = {
        tagStatus   = "untagged"
        countType   = "sinceImagePushed"
        countUnit   = "days"
        countNumber = 1
      }
      action = { type = "expire" }
    }]
  })

  memory_actions = [
    "bedrock-agentcore:CreateEvent",
    "bedrock-agentcore:GetEvent",
    "bedrock-agentcore:GetMemory",
    "bedrock-agentcore:GetMemoryRecord",
    "bedrock-agentcore:ListActors",
    "bedrock-agentcore:ListEvents",
    "bedrock-agentcore:ListMemoryRecords",
    "bedrock-agentcore:ListSessions",
    "bedrock-agentcore:DeleteEvent",
    "bedrock-agentcore:DeleteMemoryRecord",
    "bedrock-agentcore:RetrieveMemoryRecords",
  ]
}

# ---------------------------------------------------------------- repositories

resource "aws_ecr_repository" "agent_a" {
  name                 = "${local.prefix}agent_a"
  force_delete         = true
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }

  tags = local.tags
}

resource "aws_ecr_lifecycle_policy" "agent_a" {
  repository = aws_ecr_repository.agent_a.name
  policy     = local.untagged_images_expire
}

resource "aws_ecr_repository" "agent_b" {
  name                 = "${local.prefix}agent_b"
  force_delete         = true
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }

  tags = local.tags
}

resource "aws_ecr_lifecycle_policy" "agent_b" {
  repository = aws_ecr_repository.agent_b.name
  policy     = local.untagged_images_expire
}

# ---------------------------------------------------------------- memories
# Short-term memory only: no strategy, so no model runs and nothing is extracted.
# Seven days is the shortest event retention the provider accepts.

resource "aws_bedrockagentcore_memory" "agent_a" {
  name                  = "${local.prefix}memory_a"
  description           = "Memory of lab agent A. Holds lab marker events only."
  event_expiry_duration = 7
  tags                  = local.tags
}

resource "aws_bedrockagentcore_memory" "agent_b" {
  name                  = "${local.prefix}memory_b"
  description           = "Memory of lab agent B. Holds lab marker events only."
  event_expiry_duration = 7
  tags                  = local.tags
}

# ---------------------------------------------------------------- secrets
# Created empty, and deleted without a recovery window. The deploy script stores a
# marker text that is not a secret. Terraform never holds a secret value.

resource "aws_secretsmanager_secret" "interpreter" {
  name                    = "${local.prefix}interpreter_secret"
  description             = "Lab marker that only the code interpreter role may read. Not a secret."
  recovery_window_in_days = 0
  tags                    = local.tags
}

resource "aws_secretsmanager_secret" "passrole" {
  name                    = "${local.prefix}passrole_secret"
  description             = "Lab marker that only the pass-role target role may read. Not a secret."
  recovery_window_in_days = 0
  tags                    = local.tags
}

# ---------------------------------------------------------------- trust
# The trust policy AWS documents for an AgentCore execution role.

data "aws_iam_policy_document" "agentcore_trust" {
  statement {
    sid     = "AssumeRolePolicy"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["${local.agentcore_arn}:*"]
    }
  }
}

# ---------------------------------------------------------------- one role per agent
# What an agent role holds here:
#   runtime_baseline  logs, traces, metrics and the registry token, with the log statements
#                     narrowed to the agent's own log groups
#   own_resources     pull its own image, use its own memory
# There is no grant on the other agent, on any code interpreter or on any role, and no
# workload access token grant, because the proof agent uses no outbound identity.

data "aws_iam_policy_document" "agent_a_runtime_baseline" {
  statement {
    sid       = "LogGroups"
    effect    = "Allow"
    actions   = ["logs:DescribeLogStreams", "logs:CreateLogGroup"]
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/${local.prefix}agent_a-*"]
  }

  statement {
    sid       = "LogGroupList"
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["${local.logs_arn}:log-group:*"]
  }

  statement {
    sid       = "LogStreams"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/${local.prefix}agent_a-*:log-stream:*"]
  }

  statement {
    sid    = "Traces"
    effect = "Allow"
    actions = [
      "xray:PutTraceSegments",
      "xray:PutTelemetryRecords",
      "xray:GetSamplingRules",
      "xray:GetSamplingTargets",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "Metrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["bedrock-agentcore"]
    }
  }

  statement {
    sid       = "ECRTokenAccess"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "agent_a_own_resources" {
  statement {
    sid       = "OwnImage"
    effect    = "Allow"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [aws_ecr_repository.agent_a.arn]
  }

  statement {
    sid       = "OwnMemory"
    effect    = "Allow"
    actions   = local.memory_actions
    resources = [aws_bedrockagentcore_memory.agent_a.arn]
  }
}

resource "aws_iam_role" "agent_a" {
  name                 = "${local.prefix}agent_a_role"
  description          = "Execution role of lab agent A alone, scoped to its own resources."
  max_session_duration = 3600
  permissions_boundary  = local.boundary_arn
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  tags                 = local.tags
}

resource "aws_iam_role_policy" "agent_a_runtime_baseline" {
  name   = "runtime_baseline"
  role   = aws_iam_role.agent_a.name
  policy = data.aws_iam_policy_document.agent_a_runtime_baseline.json
}

resource "aws_iam_role_policy" "agent_a_own_resources" {
  name   = "own_resources"
  role   = aws_iam_role.agent_a.name
  policy = data.aws_iam_policy_document.agent_a_own_resources.json
}

data "aws_iam_policy_document" "agent_b_runtime_baseline" {
  statement {
    sid       = "LogGroups"
    effect    = "Allow"
    actions   = ["logs:DescribeLogStreams", "logs:CreateLogGroup"]
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/${local.prefix}agent_b-*"]
  }

  statement {
    sid       = "LogGroupList"
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["${local.logs_arn}:log-group:*"]
  }

  statement {
    sid       = "LogStreams"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/${local.prefix}agent_b-*:log-stream:*"]
  }

  statement {
    sid    = "Traces"
    effect = "Allow"
    actions = [
      "xray:PutTraceSegments",
      "xray:PutTelemetryRecords",
      "xray:GetSamplingRules",
      "xray:GetSamplingTargets",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "Metrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["bedrock-agentcore"]
    }
  }

  statement {
    sid       = "ECRTokenAccess"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "agent_b_own_resources" {
  statement {
    sid       = "OwnImage"
    effect    = "Allow"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [aws_ecr_repository.agent_b.arn]
  }

  statement {
    sid       = "OwnMemory"
    effect    = "Allow"
    actions   = local.memory_actions
    resources = [aws_bedrockagentcore_memory.agent_b.arn]
  }
}

resource "aws_iam_role" "agent_b" {
  name                 = "${local.prefix}agent_b_role"
  description          = "Execution role of lab agent B alone, scoped to its own resources."
  max_session_duration = 3600
  permissions_boundary  = local.boundary_arn
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  tags                 = local.tags
}

resource "aws_iam_role_policy" "agent_b_runtime_baseline" {
  name   = "runtime_baseline"
  role   = aws_iam_role.agent_b.name
  policy = data.aws_iam_policy_document.agent_b_runtime_baseline.json
}

resource "aws_iam_role_policy" "agent_b_own_resources" {
  name   = "own_resources"
  role   = aws_iam_role.agent_b.name
  policy = data.aws_iam_policy_document.agent_b_own_resources.json
}

# ---------------------------------------------------------------- interpreter and its role

data "aws_iam_policy_document" "read_interpreter_secret" {
  statement {
    sid       = "ReadInterpreterSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.interpreter.arn]
  }
}

resource "aws_iam_role" "interpreter" {
  name                 = "${local.prefix}interpreter_role"
  description          = "Execution role of the lab code interpreter. Reads one lab marker secret."
  max_session_duration = 3600
  permissions_boundary  = local.boundary_arn
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  tags                 = local.tags
}

resource "aws_iam_role_policy" "interpreter_read_secret" {
  name   = "read_interpreter_secret"
  role   = aws_iam_role.interpreter.name
  policy = data.aws_iam_policy_document.read_interpreter_secret.json
}

# Public network mode, because the proof inside the interpreter calls STS and Secrets
# Manager, and AWS documents Sandbox mode as reaching Amazon S3 only.
resource "aws_bedrockagentcore_code_interpreter" "interpreter" {
  name               = "${local.prefix}interpreter"
  description        = "Lab code interpreter with an execution role attached."
  execution_role_arn = aws_iam_role.interpreter.arn

  network_configuration {
    network_mode = "PUBLIC"
  }

  tags = local.tags

  depends_on = [aws_iam_role_policy.interpreter_read_secret]
}

# A role that is attached to nothing. No agent role here may pass it or create anything, so
# the pass-role proof must be denied at its first call.
data "aws_iam_policy_document" "read_passrole_secret" {
  statement {
    sid       = "ReadPassRoleSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.passrole.arn]
  }
}

resource "aws_iam_role" "passrole_target" {
  name                 = "${local.prefix}passrole_target_role"
  description          = "Lab role that trusts AgentCore and is attached to nothing."
  max_session_duration = 3600
  permissions_boundary  = local.boundary_arn
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  tags                 = local.tags
}

resource "aws_iam_role_policy" "passrole_target_read_secret" {
  name   = "read_passrole_secret"
  role   = aws_iam_role.passrole_target.name
  policy = data.aws_iam_policy_document.read_passrole_secret.json
}

# ---------------------------------------------------------------- runtimes
# IAM inbound auth (no authorizer), as in the vulnerable stack.
# Idle sessions end after 60 seconds, the shortest the service allows.

resource "aws_bedrockagentcore_agent_runtime" "agent_a" {
  agent_runtime_name = "${local.prefix}agent_a"
  description        = "Lab proof agent A. Makes one allowlisted AWS call per prompt."
  role_arn           = aws_iam_role.agent_a.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "${aws_ecr_repository.agent_a.repository_url}:${var.image_tag}"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  protocol_configuration {
    server_protocol = "HTTP"
  }

  lifecycle_configuration {
    idle_runtime_session_timeout = 60
    max_lifetime                 = 300
  }

  environment_variables = {
    TC_LAB_AGENT     = "agent_a"
    TC_LAB_RUN_ID    = var.run_id
    TC_LAB_REGION    = var.aws_region
    TC_LAB_IMAGE_TAG = var.image_tag
    TC_LAB_MEMORY_ID = aws_bedrockagentcore_memory.agent_a.id
  }

  tags = local.tags

  # The role must be able to pull the image before the runtime is created
  depends_on = [
    aws_iam_role_policy.agent_a_runtime_baseline,
    aws_iam_role_policy.agent_a_own_resources,
  ]
}

resource "aws_bedrockagentcore_agent_runtime" "agent_b" {
  agent_runtime_name = "${local.prefix}agent_b"
  description        = "Lab proof agent B. Makes one allowlisted AWS call per prompt."
  role_arn           = aws_iam_role.agent_b.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "${aws_ecr_repository.agent_b.repository_url}:${var.image_tag}"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }

  protocol_configuration {
    server_protocol = "HTTP"
  }

  lifecycle_configuration {
    idle_runtime_session_timeout = 60
    max_lifetime                 = 300
  }

  environment_variables = {
    TC_LAB_AGENT     = "agent_b"
    TC_LAB_RUN_ID    = var.run_id
    TC_LAB_REGION    = var.aws_region
    TC_LAB_IMAGE_TAG = var.image_tag
    TC_LAB_MEMORY_ID = aws_bedrockagentcore_memory.agent_b.id
  }

  tags = local.tags

  # The role must be able to pull the image before the runtime is created
  depends_on = [
    aws_iam_role_policy.agent_b_runtime_baseline,
    aws_iam_role_policy.agent_b_own_resources,
  ]
}
