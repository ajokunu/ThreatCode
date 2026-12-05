output "variant" {
  description = "Which lab stack this is."
  value       = "vulnerable"
}

output "run_id" {
  description = "The run id of this stack."
  value       = var.run_id
}

output "agent_a_runtime_arn" {
  description = "ARN of the runtime of lab agent A."
  value       = aws_bedrockagentcore_agent_runtime.agent_a.agent_runtime_arn
}

output "agent_b_runtime_arn" {
  description = "ARN of the runtime of lab agent B."
  value       = aws_bedrockagentcore_agent_runtime.agent_b.agent_runtime_arn
}

output "interpreter_id" {
  description = "Id of the lab code interpreter."
  value       = aws_bedrockagentcore_code_interpreter.interpreter.code_interpreter_id
}
