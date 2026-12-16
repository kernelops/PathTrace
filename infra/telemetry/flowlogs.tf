# VPC Flow Logs: records which network connections were actually made (source/dest IP, port,
# accept/reject). Phase N5 compares this against the graph's theoretical "reaches" edges: an edge
# with no matching flow log is a path that exists on paper but has never been used.
#
# This stack does not own the lab's VPC, so it looks it up by tag rather than depending on the lab's
# Terraform state. If the lab is not currently built, var.lab_vpc_id stays empty and this file creates
# nothing (count = 0 everywhere) -- telemetry can be applied before, after, or independently of the lab.
#
#   make telemetry-up                                        # flow logs skipped, lab not up
#   make telemetry-up TFARGS="-var lab_vpc_id=vpc-xxxx"       # flow logs attached to that VPC
# `make up` (the lab) prints the vpc_id output you need.

resource "aws_cloudwatch_log_group" "flow_logs" {
  count             = var.lab_vpc_id != "" ? 1 : 0
  name              = "/pathtrace/vpc-flow-logs"
  retention_in_days = 14
}

resource "aws_iam_role" "flow_logs" {
  count = var.lab_vpc_id != "" ? 1 : 0
  name  = "pt-flow-logs-to-cwl"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  count = var.lab_vpc_id != "" ? 1 : 0
  name  = "write-flow-logs"
  role  = aws_iam_role.flow_logs[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow_logs[0].arn}:*"
    }]
  })
}

resource "aws_flow_log" "lab" {
  count = var.lab_vpc_id != "" ? 1 : 0

  vpc_id                   = var.lab_vpc_id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs[0].arn
  iam_role_arn             = aws_iam_role.flow_logs[0].arn
  max_aggregation_interval = 60

  # Readable, delimiter-separated fields matching the Athena table in athena.tf.
  log_format = "$${version} $${account-id} $${interface-id} $${srcaddr} $${dstaddr} $${srcport} $${dstport} $${protocol} $${packets} $${bytes} $${start} $${end} $${action} $${log-status}"

  tags = { Name = "pt-lab-flow-logs" }
}

# Also land a copy in S3 so Athena can query history beyond the CloudWatch Logs retention window.
resource "aws_flow_log" "lab_to_s3" {
  count = var.lab_vpc_id != "" ? 1 : 0

  vpc_id                   = var.lab_vpc_id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${aws_s3_bucket.evidence.arn}/flowlogs"
  max_aggregation_interval = 60

  destination_options {
    file_format        = "parquet"
    per_hour_partition = true
  }

  tags = { Name = "pt-lab-flow-logs-s3" }
}
