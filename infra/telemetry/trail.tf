# The CloudTrail trail: the single most important piece of N3. It records every API call as who,
# when, from where and what. Provenance (phase N5) is built entirely on these records.
#
# Design choices and why:
#   - Management events: always on, and the FIRST copy of a management trail is free.
#   - S3 data events: ONLY on the customer-data bucket (so GetObject/PutObject on it is recorded).
#     Data events are billed per 100,000 events; limiting the selector to one bucket keeps this near $0
#     at lab volume.
#   - Log file validation: on. This lets us prove the logs were not tampered with (N5's integrity gate).
#   - Multi-region: off by default (var.multi_region_trail). The Free plan may reject multi-region
#     trails ("multi-region features are not supported"). Global service events (IAM, STS) are still
#     captured by include_global_service_events even on a single-region trail, and those events are
#     always written to us-east-1 regardless of your trail's home region -- see docs/aws-account-notes.md.
#   - CloudWatch Logs delivery: on, with a short retention, so recent events can be queried with
#     Logs Insights without waiting for Athena partitions, and so the CIS-style alarms below can fire
#     in near-real-time.

resource "aws_cloudtrail" "evidence" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.evidence.id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = var.multi_region_trail
  include_global_service_events = true
  enable_log_file_validation    = true

  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.trail_to_logs.arn

  advanced_event_selector {
    name = "management-events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  advanced_event_selector {
    name = "s3-data-events-on-customer-data-only"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field       = "resources.ARN"
      starts_with = ["${local.customer_bucket_arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.evidence, aws_iam_role_policy.trail_to_logs]
}

# ---------------------------------------------------------------------------
# CloudWatch Logs delivery: CloudTrail needs a role that lets it write to one specific log group.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "trail" {
  name              = "/pathtrace/cloudtrail"
  retention_in_days = 30
}

resource "aws_iam_role" "trail_to_logs" {
  name = "pt-trail-to-logs"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "trail_to_logs" {
  name = "write-one-log-group"
  role = aws_iam_role.trail_to_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail.arn}:*"
    }]
  })
}

# ---------------------------------------------------------------------------
# Integrity check. Run after any session where provenance matters, before trusting the logs.
# `make validate-logs` wraps this.
# ---------------------------------------------------------------------------
# (the script lives at scripts/validate_logs.sh; nothing to declare here)

# ---------------------------------------------------------------------------
# CIS-style alarms: a handful of events that should never happen quietly. Cheap (CloudWatch's
# always-free tier covers 10 alarms and 1M API requests at this volume) and a useful comparison
# against the custom detection rules (phase N6/S5) -- these are the "boring but mandatory" ones.
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "telemetry_alarms" {
  name = "pt-telemetry-alarms"
}

resource "aws_sns_topic_subscription" "telemetry_alarms_email" {
  count     = var.alarm_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.telemetry_alarms.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

locals {
  cis_alarms = {
    root_use = {
      pattern   = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      threshold = 1
    }
    console_login_no_mfa = {
      pattern   = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") }"
      threshold = 1
    }
    cloudtrail_changed = {
      pattern   = "{ ($.eventName = \"StopLogging\") || ($.eventName = \"DeleteTrail\") || ($.eventName = \"UpdateTrail\") || ($.eventName = \"PutEventSelectors\") }"
      threshold = 1
    }
    iam_policy_changed = {
      pattern   = "{ ($.eventSource = \"iam.amazonaws.com\") && (($.eventName = \"CreatePolicy\") || ($.eventName = \"AttachRolePolicy\") || ($.eventName = \"AttachUserPolicy\") || ($.eventName = \"CreatePolicyVersion\")) }"
      threshold = 1
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each       = local.cis_alarms
  name           = "pt-${each.key}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name      = "pt-${each.key}-count"
    namespace = "PathTrace/CIS"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each            = local.cis_alarms
  alarm_name          = "pt-${each.key}"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "pt-${each.key}-count"
  namespace           = "PathTrace/CIS"
  period              = 300
  statistic           = "Sum"
  threshold           = each.value.threshold
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.telemetry_alarms.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.cis]
}
