# AWS Config: a timeline of each resource's configuration over time, with links back to the
# CloudTrail event that caused each change. This is phase N5's fallback evidence source when
# CloudTrail's 90-day LookupEvents window or the S3 trail does not cover an older change.
#
# Config is the single biggest cost line in the whole project (about $0.003 per configuration item
# recorded, plus $0.001 per rule evaluation -- see docs/aws-account-notes.md and plan section 3.3).
# So the recorder is OFF by default and only ever watches a short, deliberately small list of
# resource types. Turn it on only for the sessions that need it:
#
#   make config-on     # before a provenance experiment
#   make config-off     # as soon as you are done
#
# The recorder and delivery channel resources themselves always exist (so they do not need to be
# re-created every time); only the recorder's "recording" switch (config_enabled) costs money.

resource "aws_iam_role" "config" {
  name = "pt-config-recorder"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

# AWS_ConfigRole covers reading resources; it does not cover writing to our bucket, since that bucket
# is not the "default" Config bucket naming pattern. Grant that explicitly, scoped to one prefix.
resource "aws_iam_role_policy" "config_to_evidence" {
  name = "write-config-snapshots"
  role = aws_iam_role.config.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.evidence.arn
      },
      {
        Effect    = "Allow"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence.arn}/config/AWSLogs/${local.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
    ]
  })
}

resource "aws_config_delivery_channel" "pt" {
  name           = "pt-delivery-channel"
  s3_bucket_name = aws_s3_bucket.evidence.id
  s3_key_prefix  = "config"

  depends_on = [aws_config_configuration_recorder.pt]
}

resource "aws_config_configuration_recorder" "pt" {
  name     = "pt-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = false
    include_global_resource_types = false
    resource_types = [
      "AWS::EC2::SecurityGroup",
      "AWS::EC2::Instance",
      "AWS::EC2::NetworkAcl",
      "AWS::EC2::RouteTable",
      "AWS::IAM::Role",
      "AWS::IAM::Policy",
      "AWS::IAM::User",
      "AWS::S3::Bucket",
      "AWS::KMS::Key",
      "AWS::Lambda::Function",
    ]
  }
}

resource "aws_config_configuration_recorder_status" "pt" {
  name       = aws_config_configuration_recorder.pt.name
  is_enabled = var.config_enabled

  depends_on = [aws_config_delivery_channel.pt]
}

# Three managed rules, used in N4 only to cross-check the custom posture checks (C08, C06, C02)
# against AWS's own equivalents. They only evaluate while the recorder is on.
resource "aws_config_config_rule" "restricted_ssh" {
  name = "pt-restricted-ssh"
  source {
    owner             = "AWS"
    source_identifier = "INCOMING_SSH_DISABLED"
  }
  depends_on = [aws_config_configuration_recorder.pt]
}

resource "aws_config_config_rule" "s3_public_read_prohibited" {
  name = "pt-s3-public-read-prohibited"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
  }
  depends_on = [aws_config_configuration_recorder.pt]
}

resource "aws_config_config_rule" "iam_user_mfa" {
  name = "pt-iam-user-mfa-enabled"
  source {
    owner             = "AWS"
    source_identifier = "IAM_USER_MFA_ENABLED"
  }
  depends_on = [aws_config_configuration_recorder.pt]
}
