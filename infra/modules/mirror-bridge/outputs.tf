output "kms_key_id" {
  value = aws_kms_external_key.mirror_app.id
}

output "kms_key_arn" {
  value = aws_kms_external_key.mirror_app.arn
}

output "webhook_secret_arn" {
  value = aws_secretsmanager_secret.mirror_webhook.arn
}

output "broker_function_name" {
  description = "Sync broker function name (contents/issues/pull_requests: write)."
  value       = aws_lambda_function.broker_mirror_sync.function_name
}

output "broker_translator_function_name" {
  description = "Translator broker function name (issues/pull_requests: write only)."
  value       = aws_lambda_function.broker_mirror_translator.function_name
}

output "broker_sync_function_name" {
  description = "Sync broker function name (contents/issues/pull_requests: write)."
  value       = aws_lambda_function.broker_mirror_sync.function_name
}

output "webhook_function_name" {
  value = aws_lambda_function.mirror_webhook.function_name
}

output "translator_function_name" {
  value = aws_lambda_function.mirror_translator.function_name
}

output "sync_function_name" {
  value = aws_lambda_function.mirror_sync.function_name
}

output "all_function_names" {
  description = "All mirror-bridge Lambda function names for observability error/throttle alarms."
  value = [
    aws_lambda_function.broker_mirror_translator.function_name,
    aws_lambda_function.broker_mirror_sync.function_name,
    aws_lambda_function.mirror_webhook.function_name,
    aws_lambda_function.mirror_translator.function_name,
    aws_lambda_function.mirror_sync.function_name,
  ]
}

output "state_table_name" {
  value = aws_dynamodb_table.mirror_state.name
}

output "feedback_queue_url" {
  value = aws_sqs_queue.feedback.url
}

output "sync_queue_url" {
  value = aws_sqs_queue.sync.url
}

output "queue_names" {
  description = "Primary mirror-bridge SQS queue names for oldest-message-age alarms."
  value = [
    aws_sqs_queue.feedback.name,
    aws_sqs_queue.sync.name,
  ]
}

output "dlq_names" {
  description = "Mirror-bridge SQS dead-letter queue names for immediate visibility alarms."
  value = [
    aws_sqs_queue.feedback_dlq.name,
    aws_sqs_queue.sync_dlq.name,
  ]
}
