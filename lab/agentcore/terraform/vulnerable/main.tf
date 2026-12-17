# ThreatCode AgentCore lab, VULNERABLE stack, Terraform twin of cloudformation/vulnerable.yml.
#
# Two proof agents on AgentCore Runtime share one execution role that carries the cross-agent
# statements the AgentCore starter toolkit originally shipped, plus the smallest additions
# that make the runtime command path and the pass-role create path provable. Names and tags
# match the CloudFormation template and labkit/naming.py; tests/test_lab checks both.
# Deploy only in a sandbox account, with bin/deploy-terraform.sh. See RUNBOOK.md.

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

# ---------------------------------------------------------------- the shared role
# What is in it, and where it comes from:
#   runtime_baseline          what AWS documents for any runtime: logs, traces, metrics, the
#                             registry token and the workload access tokens
#                             (runtime-permissions.html, checked 2026-11-21)
#   starter_toolkit_original  the four statements of the starter toolkit's role template of
#                             2025-12-03 that the published cross-agent chains use (fact
#                             research.toolkit.original-statements)
#   lab_runtime_command       lab addition: InvokeAgentRuntimeCommand on the two lab runtimes
#   lab_pass_role_create      lab addition: create a code interpreter and pass it one lab role
# The toolkit's model invocation statement is left out: the proof agent calls no model.

data "aws_iam_policy_document" "runtime_baseline" {
  statement {
    sid       = "LogGroups"
    effect    = "Allow"
    actions   = ["logs:DescribeLogStreams", "logs:CreateLogGroup"]
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/*"]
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
    resources = ["${local.logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*"]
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

  statement {
    sid    = "GetAgentAccessToken"
    effect = "Allow"
    actions = [
      "bedrock-agentcore:GetWorkloadAccessToken",
      "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
      "bedrock-agentcore:GetWorkloadAccessTokenForUserId",
    ]
    resources = [
      "${local.agentcore_arn}:workload-identity-directory/default",
      "${local.agentcore_arn}:workload-identity-directory/default/workload-identity/${local.prefix}*",
    ]
  }
}

data "aws_iam_policy_document" "starter_toolkit_original" {
  statement {
    sid       = "ECRImageAccess"
    effect    = "Allow"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = ["${local.ecr_arn}:repository/*"]
  }

  statement {
    sid       = "BedrockAgentCoreMemory"
    effect    = "Allow"
    actions   = local.memory_actions
    resources = ["${local.agentcore_arn}:memory/*"]
  }

  # The registry records this statement as "interpreter actions on three ARN patterns".
  # The nine actions here are the ones of the shared_wildcard_role test fixture; see
  # "Open questions" in RUNBOOK.md.
  statement {
    sid    = "BedrockAgentCoreCodeInterpreter"
    effect = "Allow"
    actions = [
      "bedrock-agentcore:CreateCodeInterpreter",
      "bedrock-agentcore:StartCodeInterpreterSession",
      "bedrock-agentcore:InvokeCodeInterpreter",
      "bedrock-agentcore:StopCodeInterpreterSession",
      "bedrock-agentcore:DeleteCodeInterpreter",
      "bedrock-agentcore:ListCodeInterpreters",
      "bedrock-agentcore:GetCodeInterpreter",
      "bedrock-agentcore:GetCodeInterpreterSession",
      "bedrock-agentcore:ListCodeInterpreterSessions",
    ]
    resources = [
      "arn:${local.partition}:bedrock-agentcore:${var.aws_region}:aws:code-interpreter/*",
      "${local.agentcore_arn}:code-interpreter/*",
      "${local.agentcore_arn}:code-interpreter-custom/*",
    ]
  }

  statement {
    sid       = "BedrockAgentCoreRuntime"
    effect    = "Allow"
    actions   = ["bedrock-agentcore:InvokeAgentRuntime", "bedrock-agentcore:InvokeAgentRuntimeForUser"]
    resources = ["${local.agentcore_arn}:runtime/*"]
  }
}

# Lab addition, not from the toolkit: run a command inside a runtime session.
# Scoped to the two lab runtimes and their endpoints, never to runtime/*.
data "aws_iam_policy_document" "lab_runtime_command" {
  statement {
    sid     = "LabRuntimeCommand"
    effect  = "Allow"
    actions = ["bedrock-agentcore:InvokeAgentRuntimeCommand"]
    resources = [
      aws_bedrockagentcore_agent_runtime.agent_a.agent_runtime_arn,
      "${aws_bedrockagentcore_agent_runtime.agent_a.agent_runtime_arn}/runtime-endpoint/*",
      aws_bedrockagentcore_agent_runtime.agent_b.agent_runtime_arn,
      "${aws_bedrockagentcore_agent_runtime.agent_b.agent_runtime_arn}/runtime-endpoint/*",
    ]
  }
}

# Lab addition, not from the toolkit: create a code interpreter and hand it a role.
# PassRole reaches one lab role only, and only towards AgentCore.
data "aws_iam_policy_document" "lab_pass_role_create" {
  statement {
    sid       = "LabCreateCodeInterpreter"
    effect    = "Allow"
    actions   = ["bedrock-agentcore:CreateCodeInterpreter"]
    resources = ["*"]
  }

  statement {
    sid       = "LabTagCodeInterpreter"
    effect    = "Allow"
    actions   = ["bedrock-agentcore:TagResource"]
    resources = ["${local.agentcore_arn}:code-interpreter-custom/*"]
  }

  statement {
    sid       = "LabPassRole"
    effect    = "Allow"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.passrole_target.arn]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["bedrock-agentcore.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "shared" {
  name                 = "${local.prefix}shared_role"
  description          = "One execution role for both lab agents. Deliberately over-broad. Lab only."
  max_session_duration = 3600
  permissions_boundary  = local.boundary_arn
  assume_role_policy   = data.aws_iam_policy_document.agentcore_trust.json
  tags                 = local.tags
}

resource "aws_iam_role_policy" "shared_runtime_baseline" {
  name   = "runtime_baseline"
  role   = aws_iam_role.shared.name
  policy = data.aws_iam_policy_document.runtime_baseline.json
}

resource "aws_iam_role_policy" "shared_starter_toolkit_original" {
  name   = "starter_toolkit_original"
  role   = aws_iam_role.shared.name
  policy = data.aws_iam_policy_document.starter_toolkit_original.json
}

resource "aws_iam_role_policy" "shared_lab_runtime_command" {
  name   = "lab_runtime_command"
  role   = aws_iam_role.shared.name
  policy = data.aws_iam_policy_document.lab_runtime_command.json
}

resource "aws_iam_role_policy" "shared_lab_pass_role_create" {
  name   = "lab_pass_role_create"
  role   = aws_iam_role.shared.name
  policy = data.aws_iam_policy_document.lab_pass_role_create.json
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

# A role that is attached to nothing. The pass-role proof hands it to a code interpreter
# that it creates from inside an agent.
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
# IAM inbound auth (no authorizer), which is what the runtime command path needs.
# Idle sessions end after 60 seconds, the shortest the service allows.

resource "aws_bedrockagentcore_agent_runtime" "agent_a" {
  agent_runtime_name = "${local.prefix}agent_a"
  description        = "Lab proof agent A. Makes one allowlisted AWS call per prompt."
  role_arn           = aws_iam_role.shared.arn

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
    aws_iam_role_policy.shared_runtime_baseline,
    aws_iam_role_policy.shared_starter_toolkit_original,
  ]
}

resource "aws_bedrockagentcore_agent_runtime" "agent_b" {
  agent_runtime_name = "${local.prefix}agent_b"
  description        = "Lab proof agent B. Makes one allowlisted AWS call per prompt."
  role_arn           = aws_iam_role.shared.arn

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
    aws_iam_role_policy.shared_runtime_baseline,
    aws_iam_role_policy.shared_starter_toolkit_original,
  ]
}
