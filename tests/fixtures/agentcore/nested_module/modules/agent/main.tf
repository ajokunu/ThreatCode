variable "name" {
  type = string
}

variable "memory_key_arn" {
  type = string
}

resource "aws_bedrockagentcore_memory" "this" {
  name                  = "${var.name}_memory"
  event_expiry_duration = 30
  # A module input fed by a root resource
  encryption_key_arn = var.memory_key_arn
}

module "role" {
  source = "./modules/role"

  name = var.name
  # An input of the nested module, fed by a resource of this module
  memory_arn = aws_bedrockagentcore_memory.this.arn
}

resource "aws_bedrockagentcore_agent_runtime" "this" {
  agent_runtime_name = "${var.name}_agent"
  # An output of the nested module
  role_arn = module.role.arn

  agent_runtime_artifact {
    container_configuration {
      container_uri = "123456789012.dkr.ecr.us-east-1.amazonaws.com/agents:${var.name}"
    }
  }

  network_configuration {
    network_mode = "PUBLIC"
  }
}

output "runtime_arn" {
  value = aws_bedrockagentcore_agent_runtime.this.agent_runtime_arn
}

output "role_arn" {
  value = module.role.arn
}
