output "jobs_queue_arn" {
  value = aws_sqs_queue.jobs.arn
}

output "jobs_queue_url" {
  value = aws_sqs_queue.jobs.url
}

output "jobs_dlq_name" {
  value = aws_sqs_queue.jobs_dlq.name
}

output "collector_dlq_name" {
  value = aws_sqs_queue.collector_dlq.name
}

output "jobs_queue_name" {
  value = aws_sqs_queue.jobs.name
}

output "jobs_table_name" {
  value = aws_dynamodb_table.jobs.name
}

output "staging_bucket_arn" {
  value = aws_s3_bucket.staging.arn
}

output "results_bucket_arn" {
  value = aws_s3_bucket.results.arn
}

output "launch_template_ids" {
  value = { for k, t in aws_launch_template.job : k => t.id }
}

output "runner_security_group_id" {
  value = aws_security_group.runner.id
}

output "dispatcher_role_arn" {
  value = aws_iam_role.fn["dispatcher"].arn
}

output "collector_role_arn" {
  value = aws_iam_role.fn["result-collector"].arn
}

output "function_names" {
  value = { for k, f in aws_lambda_function.fn : k => f.function_name }
}

output "queue_names" {
  value = [aws_sqs_queue.jobs.name, aws_sqs_queue.jobs_dlq.name, aws_sqs_queue.collector_dlq.name]
}

output "all_function_names" {
  value = [for f in aws_lambda_function.fn : f.function_name]
}

output "runner_io_role_arn" {
  value = aws_iam_role.runner_io.arn
}

output "runner_role_id" {
  description = "Unique ID of shrincs-runner-io; per-VM S3 keys are <id>:<instance-id> (CONTRACT §0)."
  value       = aws_iam_role.runner_io.unique_id
}

output "fis_spot_requeue_template_id" {
  description = "FIS experiment template for the phase 4 spot-requeue test (quarantine only; null in live)."
  value       = one(aws_fis_experiment_template.spot_requeue[*].id)
}
