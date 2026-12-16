output "evidence_bucket" {
  value = aws_s3_bucket.evidence.id
}

output "trail_arn" {
  value = aws_cloudtrail.evidence.arn
}

output "trail_name" {
  value = aws_cloudtrail.evidence.name
}

output "athena_workgroup" {
  value = aws_athena_workgroup.pathtrace.name
}

output "glue_database" {
  value = aws_glue_catalog_database.pathtrace.name
}

output "athena_results_bucket" {
  value = aws_s3_bucket.athena_results.id
}

output "alarm_topic_arn" {
  value = aws_sns_topic.telemetry_alarms.arn
}

output "config_recording" {
  description = "Whether AWS Config is currently costing money."
  value       = var.config_enabled
}

output "flow_logs_attached_to" {
  value = var.lab_vpc_id != "" ? var.lab_vpc_id : "(none: lab_vpc_id was empty)"
}

output "cloudtrail_log_group" {
  value = aws_cloudwatch_log_group.trail.name
}
